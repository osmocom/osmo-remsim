/* (C) 2018-2019 by Harald Welte <laforge@gnumonks.org>
 *
 * All Rights Reserved
 *
 * SPDX-License-Identifier: GPL-2.0+
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 */

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <getopt.h>
#include <fcntl.h>

#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/signalfd.h>
#include <netinet/tcp.h>
#include <netdb.h>

#include <osmocom/core/socket.h>
#include <osmocom/core/select.h>
#include <osmocom/core/linuxlist.h>
#include <osmocom/core/logging.h>
#include <osmocom/core/application.h>
#include <osmocom/core/fsm.h>
#include <osmocom/core/msgb.h>
#include <osmocom/core/timer.h>
#include <osmocom/core/utils.h>

#include <osmocom/gsm/ipa.h>
#include <osmocom/gsm/protocol/ipaccess.h>

#include <asn_application.h>
#include <osmocom/rspro/RsproPDU.h>

#include "asn1c_helpers.h"
#include "bankd.h"
#include "rspro_client_fsm.h"
#include "debug.h"
#include "rspro_util.h"
#include "gsmtap.h"

__thread void *talloc_asn1_ctx;
struct bankd *g_bankd;
static void *g_tall_ctx;
static char g_hostname[256];

/* Time (in seconds) a worker process is given to terminate gracefully after SIGTERM, before it
 * gets killed with SIGKILL.  This must be well below the client's T1_WAIT_CLIENT_CONN_RES (10s),
 * as a new client connection for the same bank slot may be waiting for the old worker to go away. */
#define WORKER_TERM_TIMEOUT	3
/* Time (in seconds) after which we close a rejected client connection ourselves. */
#define CLIENT_REJECT_TIMEOUT	5
/* Time (in seconds) a client is given to identify itself after establishing the connection. */
#define CLIENT_ID_TIMEOUT	10
/* Time (in seconds) for which we stop accepting connections if accept() fails. */
#define ACCEPT_RETRY_TIMEOUT	1
/* Default for the maximum duration (in seconds) of a PC/SC operation. */
#define PCSC_TIMEOUT_DEFAULT	30
/* Time (in seconds) for which a bank slot is not used after its worker process got stuck and had
 * to be killed.  Doubled each time this happens again, up to the given maximum.  Retrying at a high
 * rate would be harmful: for each killed worker, pcscd may keep a thread which is still waiting for
 * the reader, and once it has too many of them (200 by default), it refuses all new clients. */
#define SLOT_BACKOFF_MIN	10
#define SLOT_BACKOFF_MAX	3600
/* TCP keepalive parameters (seconds, seconds, number of probes) for client connections.  A client
 * sends an IPA PING every 30s, so usually there is no need for the kernel to send any probes. */
#define CLIENT_TCP_KEEPIDLE	30
#define CLIENT_TCP_KEEPINTVL	10
#define CLIENT_TCP_KEEPCNT	3
/* Maximum time (in milliseconds) for data to remain unacknowledged, see TCP_USER_TIMEOUT in tcp(7).
 * No keepalive probes are sent in this case, and the default would be more than 15 minutes. */
#define CLIENT_TCP_USER_TIMEOUT	((CLIENT_TCP_KEEPIDLE + CLIENT_TCP_KEEPINTVL * CLIENT_TCP_KEEPCNT) * 1000)

/***********************************************************************
* client connections, as seen by the main process
***********************************************************************/

enum bankd_client_state {
	/* TCP established, but peer not yet identified itself */
	BC_ST_WAIT_ID,
	/* client identified, mapping exists, waiting for the previous worker
	 * process of the same bank slot to terminate */
	BC_ST_WAIT_SLOT,
	/* connection handed over to a worker process */
	BC_ST_WORKER,
	/* connectClientRes(error) sent, waiting for the client to close the connection */
	BC_ST_REJECTED,
};

static const struct value_string bankd_client_state_names[] = {
	{ BC_ST_WAIT_ID,	"WAIT_ID" },
	{ BC_ST_WAIT_SLOT,	"WAIT_SLOT" },
	{ BC_ST_WORKER,		"WORKER" },
	{ BC_ST_REJECTED,	"REJECTED" },
	{ 0, NULL }
};

struct bankd_client {
	/* entry in bankd->clients */
	struct llist_head list;
	struct bankd *bankd;
	enum bankd_client_state state;
	/* IP:port of the client, for logging */
	char *name;
	/* IP address of the client */
	struct in_addr ip_addr;
	/* client connection; fd is -1 once handed over to a worker process */
	struct osmo_fd ofd;
	/* partially received IPA message (see ipa_msg_recv_buffered()) */
	struct msgb *rx_msg;
	/* timer for BC_ST_WAIT_ID, BC_ST_REJECTED and for terminating the worker process */
	struct osmo_timer_list timer;
	/* client slot, as indicated by the client in connectClientReq */
	struct client_slot clslot;
	/* bank slot we're mapped to (valid in BC_ST_WAIT_SLOT and BC_ST_WORKER) */
	struct bank_slot bslot;
	/* PID of the worker process (valid in BC_ST_WORKER) */
	pid_t pid;
	/* when the worker process was spawned (see monotonic_secs()) */
	time_t worker_start;
	/* whether we have already asked the worker process to terminate */
	bool term_sent;
	/* whether the worker process did not react and we had to kill it */
	bool kill_sent;
};

/* state of a bank slot, regardless of whether there is a worker process or not */
struct bankd_slot_state {
	/* most recent back-off period in seconds; 0 if the reader is considered to be fine */
	unsigned int backoff;
	/* do not spawn a worker process before this point in time (see monotonic_secs()) */
	time_t backoff_until;
};

#define LOGBC(bc, lvl, fmt, args...) \
	LOGP(DMAIN, lvl, "Client(%s C%u:%u %s): " fmt, (bc)->name, \
	     (bc)->clslot.client_id, (bc)->clslot.slot_nr, \
	     get_value_string(bankd_client_state_names, (bc)->state), ## args)

static void bankd_client_dispatch(struct bankd_client *bc);

static time_t monotonic_secs(void)
{
	struct timespec ts;

	OSMO_ASSERT(osmo_clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
	return ts.tv_sec;
}

static void bankd_client_set_state(struct bankd_client *bc, enum bankd_client_state state)
{
	LOGBC(bc, LOGL_DEBUG, "Changing state to %s\n", get_value_string(bankd_client_state_names, state));
	bc->state = state;
}

static void bankd_client_free(struct bankd_client *bc)
{
	osmo_timer_del(&bc->timer);
	if (bc->ofd.fd >= 0) {
		osmo_fd_unregister(&bc->ofd);
		close(bc->ofd.fd);
		bc->ofd.fd = -1;
	}
	if (bc->rx_msg)
		msgb_free(bc->rx_msg);
	llist_del(&bc->list);
	talloc_free(bc);
}

static struct bankd_client *bankd_client_by_pid(struct bankd *bankd, pid_t pid)
{
	struct bankd_client *bc;

	llist_for_each_entry(bc, &bankd->clients, list) {
		if (bc->state == BC_ST_WORKER && bc->pid == pid)
			return bc;
	}
	return NULL;
}

/* find the client connection, which has been handed over to a worker process for the given bank slot */
static struct bankd_client *bankd_client_by_worker_slot(struct bankd *bankd, const struct bank_slot *bs)
{
	struct bankd_client *bc;

	llist_for_each_entry(bc, &bankd->clients, list) {
		if (bc->state == BC_ST_WORKER && bank_slot_equals(&bc->bslot, bs))
			return bc;
	}
	return NULL;
}

/* send data to the client.  This never blocks: a client which doesn't read what we send is broken. */
static int bankd_client_send(struct bankd_client *bc, const uint8_t *data, size_t len)
{
	ssize_t rc;

	rc = send(bc->ofd.fd, data, len, MSG_DONTWAIT | MSG_NOSIGNAL);
	if (rc != len) {
		LOGBC(bc, LOGL_ERROR, "Error sending %zu bytes: %s\n", len,
		      rc < 0 ? strerror(errno) : "short write");
		return -EIO;
	}
	return 0;
}

static int bankd_client_send_rspro(struct bankd_client *bc, RsproPDU_t *pdu)
{
	struct msgb *msg = rspro_enc_msg(pdu);
	int rc;

	if (!msg) {
		ASN_STRUCT_FREE(asn_DEF_RsproPDU, pdu);
		LOGBC(bc, LOGL_ERROR, "Error encoding RSPRO\n");
		return -EINVAL;
	}

	msg->l2h = msg->data;
	ipa_prepend_header_ext(msg, IPAC_PROTO_EXT_RSPRO);
	ipa_prepend_header(msg, IPAC_PROTO_OSMO);

	rc = bankd_client_send(bc, msgb_data(msg), msgb_length(msg));
	msgb_free(msg);
	return rc;
}

static int bankd_client_send_ccm(struct bankd_client *bc, uint8_t msg_type)
{
	const uint8_t msg[] = { 0x00, 0x01, IPAC_PROTO_IPACCESS, msg_type };
	return bankd_client_send(bc, msg, sizeof(msg));
}

/* respond to the client's connectClientReq with the given (error) result, and wait for the
 * client to close the connection (it does so upon receiving a result other than 'ok'). */
static void bankd_client_reject(struct bankd_client *bc, e_ResultCode res)
{
	RsproPDU_t *resp;

	resp = rspro_gen_ConnectClientRes(&bc->bankd->comp_id, res);
	if (resp)
		bankd_client_send_rspro(bc, resp);
	bankd_client_set_state(bc, BC_ST_REJECTED);
	osmo_timer_schedule(&bc->timer, CLIENT_REJECT_TIMEOUT, 0);
}

/* get rid of a client connection: ask its worker process (if any) to terminate */
static void bankd_client_terminate(struct bankd_client *bc)
{
	switch (bc->state) {
	case BC_ST_WORKER:
		if (bc->term_sent)
			break;
		LOGBC(bc, LOGL_INFO, "Terminating worker process %d\n", (int) bc->pid);
		kill(bc->pid, SIGTERM);
		bc->term_sent = true;
		/* the client will be free()d once the worker process is gone, see bankd_reap_workers() */
		osmo_timer_schedule(&bc->timer, WORKER_TERM_TIMEOUT, 0);
		break;
	default:
		bankd_client_free(bc);
		break;
	}
}

static void bankd_client_timer_cb(void *data)
{
	struct bankd_client *bc = data;

	switch (bc->state) {
	case BC_ST_WORKER:
		LOGBC(bc, LOGL_ERROR, "Worker process %d did not terminate within %us, killing it\n",
		      (int) bc->pid, WORKER_TERM_TIMEOUT);
		kill(bc->pid, SIGKILL);
		bc->kill_sent = true;
		break;
	case BC_ST_WAIT_ID:
		LOGBC(bc, LOGL_NOTICE, "Client did not identify itself within %us, closing connection\n",
		      CLIENT_ID_TIMEOUT);
		bankd_client_free(bc);
		break;
	case BC_ST_REJECTED:
		LOGBC(bc, LOGL_INFO, "Closing rejected connection\n");
		bankd_client_free(bc);
		break;
	default:
		OSMO_ASSERT(0);
	}
}

static int bankd_client_handle_connectClientReq(struct bankd_client *bc, const RsproPDU_t *pdu)
{
	const struct ComponentIdentity *cid = &pdu->msg.choice.connectClientReq.identity;
	struct bankd_client *bc2, *bc2_next;

	LOGBC(bc, LOGL_INFO, "Rx RSPRO connectClientReq(T=%lu, N='%s', SW='%s', VER='%s')\n",
	      cid->type, cid->name.buf, cid->software.buf, cid->swVersion.buf);

	if (bc->state != BC_ST_WAIT_ID) {
		LOGBC(bc, LOGL_ERROR, "Unexpected connectClientReq\n");
		return -EINVAL;
	}

	if (!pdu->msg.choice.connectClientReq.clientSlot) {
		LOGBC(bc, LOGL_ERROR, "missing clientID, aborting\n");
		bankd_client_reject(bc, ResultCode_illegalClientId);
		return 0;
	}
	bc->clslot.client_id = pdu->msg.choice.connectClientReq.clientSlot->clientId;
	bc->clslot.slot_nr = pdu->msg.choice.connectClientReq.clientSlot->slotNr;

	/* the client has identified itself in time (see CLIENT_ID_TIMEOUT) */
	osmo_timer_del(&bc->timer);

	/* There can be only one connection per client slot.  A new connection from the same IP address
	 * replaces the old one, which is most likely a stale connection that hasn't been detected as such
	 * yet.  A connection from elsewhere must not disturb a possibly working session, so we reject it. */
	llist_for_each_entry_safe(bc2, bc2_next, &bc->bankd->clients, list) {
		if (bc2 == bc || bc2->state == BC_ST_WAIT_ID || bc2->state == BC_ST_REJECTED)
			continue;
		if (!client_slot_equals(&bc2->clslot, &bc->clslot))
			continue;
		if (bc2->term_sent)
			continue; /* already on its way out */
		if (bc2->ip_addr.s_addr != bc->ip_addr.s_addr) {
			LOGBC(bc, LOGL_ERROR, "Client slot is already in use by a connection from %s, "
			      "rejecting the new one\n", bc2->name);
			bankd_client_reject(bc, ResultCode_identityInUse);
			return 0;
		}
		LOGBC(bc2, LOGL_INFO, "Replaced by a new connection from %s\n", bc->name);
		bankd_client_terminate(bc2);
	}

	bankd_client_dispatch(bc);
	return 0;
}

static int bankd_client_handle_rspro(struct bankd_client *bc, const RsproPDU_t *pdu)
{
	/* we don't care about anything the client sends after we've rejected it */
	if (bc->state == BC_ST_REJECTED)
		return 0;

	switch (pdu->msg.present) {
	case RsproPDUchoice_PR_connectClientReq:
		return bankd_client_handle_connectClientReq(bc, pdu);
	default:
		LOGBC(bc, LOGL_ERROR, "Rx unexpected RSPRO %s\n", rspro_msgt_name(pdu));
		return -EINVAL;
	}
}

/* handle a complete IPA message received from the client */
static int bankd_client_handle_msg(struct bankd_client *bc, struct msgb *msg)
{
	const struct ipaccess_head *hh = (const struct ipaccess_head *) msgb_data(msg);
	RsproPDU_t *pdu;
	int rc;

	switch (hh->proto) {
	case IPAC_PROTO_IPACCESS:
		switch (msg->l2h[0]) {
		case IPAC_MSGT_PING:
			return bankd_client_send_ccm(bc, IPAC_MSGT_PONG);
		case IPAC_MSGT_ID_ACK:
			return bankd_client_send_ccm(bc, IPAC_MSGT_ID_ACK);
		default:
			LOGBC(bc, LOGL_INFO, "IPA CCM 0x%02x not implemented yet\n", msg->l2h[0]);
			return 0;
		}
	case IPAC_PROTO_OSMO:
		if (msgb_l2len(msg) < 1 || msg->l2h[0] != IPAC_PROTO_EXT_RSPRO) {
			LOGBC(bc, LOGL_ERROR, "Received unsupported IPA EXT protocol != RSPRO\n");
			return -EINVAL;
		}
		msg->l2h++; /* skip the IPA EXT header */
		pdu = rspro_dec_msg(msg);
		if (!pdu) {
			LOGBC(bc, LOGL_ERROR, "Error during BER decode of RSPRO\n");
			return -EINVAL;
		}
		rc = bankd_client_handle_rspro(bc, pdu);
		ASN_STRUCT_FREE(asn_DEF_RsproPDU, pdu);
		return rc;
	default:
		LOGBC(bc, LOGL_ERROR, "Received unsupported IPA protocol != OSMO: 0x%02x\n", hh->proto);
		return -EINVAL;
	}
}

static int bankd_client_read_cb(struct osmo_fd *ofd, unsigned int what)
{
	struct bankd_client *bc = ofd->data;
	struct msgb *msg = NULL;
	int rc;

	/* This reads exactly one IPA message (header and payload) and never more, so
	 * that nothing is left in our buffers when handing over to a worker process. */
	rc = ipa_msg_recv_buffered(ofd->fd, &msg, &bc->rx_msg);
	if (rc == -EAGAIN)
		return 0;
	if (rc <= 0) {
		LOGBC(bc, LOGL_INFO, "Connection closed (%d)\n", rc);
		bankd_client_free(bc);
		return 0;
	}

	rc = bankd_client_handle_msg(bc, msg);
	msgb_free(msg);
	if (rc < 0) {
		LOGBC(bc, LOGL_NOTICE, "Closing connection\n");
		bankd_client_free(bc);
		return 0;
	}

	/* a hand-over may have been postponed due to a partially received message */
	if (bc->state == BC_ST_WAIT_SLOT)
		bankd_client_dispatch(bc);

	return 0;
}

/* Make the kernel detect clients which disappeared without closing the connection (power loss,
 * network outage, ...).  Otherwise a worker process would occupy its bank slot forever.  These
 * are properties of the socket, so they remain in effect in the worker process. */
static void bankd_client_set_keepalive(struct bankd_client *bc, int fd)
{
	static const struct {
		const char *name;
		int level;
		int optname;
		int value;
	} opts[] = {
		{ "SO_KEEPALIVE",	SOL_SOCKET,	SO_KEEPALIVE,		1 },
		{ "TCP_KEEPIDLE",	IPPROTO_TCP,	TCP_KEEPIDLE,		CLIENT_TCP_KEEPIDLE },
		{ "TCP_KEEPINTVL",	IPPROTO_TCP,	TCP_KEEPINTVL,		CLIENT_TCP_KEEPINTVL },
		{ "TCP_KEEPCNT",	IPPROTO_TCP,	TCP_KEEPCNT,		CLIENT_TCP_KEEPCNT },
		{ "TCP_USER_TIMEOUT",	IPPROTO_TCP,	TCP_USER_TIMEOUT,	CLIENT_TCP_USER_TIMEOUT },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(opts); i++) {
		if (setsockopt(fd, opts[i].level, opts[i].optname, &opts[i].value, sizeof(opts[i].value)) < 0)
			LOGBC(bc, LOGL_ERROR, "Unable to set %s: %s\n", opts[i].name, strerror(errno));
	}
}

static void bankd_accept_timer_cb(void *data)
{
	struct bankd *bankd = data;

	osmo_fd_read_enable(&bankd->accept_ofd);
}

static int bankd_accept_cb(struct osmo_fd *ofd, unsigned int what)
{
	struct bankd *bankd = ofd->data;
	struct sockaddr_storage ss;
	socklen_t ss_len = sizeof(ss);
	char host[NI_MAXHOST], port[NI_MAXSERV];
	struct bankd_client *bc;
	int fd;

	fd = accept(ofd->fd, (struct sockaddr *) &ss, &ss_len);
	if (fd < 0) {
		LOGP(DMAIN, LOGL_ERROR, "accept() failed: %s\n", strerror(errno));
		/* The socket remains readable in case of e.g. EMFILE, so we would end up in a busy loop */
		osmo_fd_read_disable(&bankd->accept_ofd);
		osmo_timer_schedule(&bankd->accept_timer, ACCEPT_RETRY_TIMEOUT, 0);
		return 0;
	}

	bc = talloc_zero(bankd, struct bankd_client);
	OSMO_ASSERT(bc);
	bc->bankd = bankd;
	bc->state = BC_ST_WAIT_ID;
	bc->pid = -1;
	if (ss.ss_family == AF_INET)
		bc->ip_addr = ((const struct sockaddr_in *) &ss)->sin_addr;
	if (getnameinfo((const struct sockaddr *) &ss, ss_len, host, sizeof(host),
			port, sizeof(port), NI_NUMERICHOST | NI_NUMERICSERV) == 0)
		bc->name = talloc_asprintf(bc, "%s:%s", host, port);
	else
		bc->name = talloc_strdup(bc, "unknown");
	osmo_timer_setup(&bc->timer, bankd_client_timer_cb, bc);
	bankd_client_set_keepalive(bc, fd);

	/* Note: this puts the socket into non-blocking mode.  The worker process uses
	 * blocking I/O, so bankd_spawn_worker() has to revert this. */
	osmo_fd_setup(&bc->ofd, fd, OSMO_FD_READ, bankd_client_read_cb, bc, 0);
	if (osmo_fd_register(&bc->ofd) < 0) {
		LOGP(DMAIN, LOGL_ERROR, "Unable to register client connection\n");
		close(fd);
		talloc_free(bc);
		return 0;
	}
	llist_add_tail(&bc->list, &bankd->clients);
	osmo_timer_schedule(&bc->timer, CLIENT_ID_TIMEOUT, 0);

	LOGBC(bc, LOGL_INFO, "Accepted connection\n");
	return 0;
}

/***********************************************************************
* worker processes
***********************************************************************/

/* close all file descriptors >= lowfd; to be called in the child after fork() */
static void close_fds_from(int lowfd)
{
	long max, i;

#ifdef SYS_close_range
	if (syscall(SYS_close_range, lowfd, ~0U, 0) == 0)
		return;
#endif
	max = sysconf(_SC_OPEN_MAX);
	if (max < 0)
		max = 1024;
	for (i = lowfd; i < max; i++)
		close(i);
}

/* spawn a worker process, handing over the given client connection 'fd' to it */
static pid_t bankd_spawn_worker(struct bankd *bankd, int fd, const struct bank_slot *bs,
				const struct client_slot *cs, const char *reader)
{
	char bs_str[16], cs_str[16], gsmtap_slot_str[16], log_level_str[16];
	char pcsc_timeout_str[16];
	const char *argv[24];
	unsigned int argc = 0;
	pid_t ppid = getpid();
	sigset_t sigset;
	int flags;
	pid_t pid;

	snprintf(bs_str, sizeof(bs_str), "%u:%u", bs->bank_id, bs->slot_nr);
	snprintf(cs_str, sizeof(cs_str), "%u:%u", cs->client_id, cs->slot_nr);
	snprintf(gsmtap_slot_str, sizeof(gsmtap_slot_str), "%d", bankd->cfg.gsmtap_slot);
	snprintf(pcsc_timeout_str, sizeof(pcsc_timeout_str), "%d", bankd->cfg.pcsc_timeout);
	snprintf(log_level_str, sizeof(log_level_str), "%d", bankd->cfg.log_level);

	argv[argc++] = "osmo-remsim-bankd";
	argv[argc++] = "--worker";
	argv[argc++] = "--bank-slot";
	argv[argc++] = bs_str;
	argv[argc++] = "--client-slot";
	argv[argc++] = cs_str;
	argv[argc++] = "--reader";
	argv[argc++] = reader;
	argv[argc++] = "--pcsc-timeout";
	argv[argc++] = pcsc_timeout_str;
	if (bankd->cfg.permit_shared_pcsc)
		argv[argc++] = "--permit-shared-pcsc";
	if (bankd->cfg.gsmtap_host) {
		argv[argc++] = "--gsmtap-ip";
		argv[argc++] = bankd->cfg.gsmtap_host;
		argv[argc++] = "--gsmtap-slot";
		argv[argc++] = gsmtap_slot_str;
	}
	if (bankd->cfg.log_mask) {
		argv[argc++] = "--debug";
		argv[argc++] = bankd->cfg.log_mask;
	}
	if (bankd->cfg.log_level >= 0) {
		argv[argc++] = "--log-level";
		argv[argc++] = log_level_str;
	}
	if (bankd->cfg.log_timestamp)
		argv[argc++] = "--timestamp";
	if (bankd->cfg.log_disable_color)
		argv[argc++] = "--disable-color";
	argv[argc++] = NULL;
	OSMO_ASSERT(argc <= ARRAY_SIZE(argv));

	pid = fork();
	if (pid < 0)
		return -errno;
	if (pid > 0)
		return pid;

	/* child process: no logging, talloc or other libosmocore functions from here on */

	/* The signal mask is inherited through execv().  Keep the signals we may send to the worker
	 * blocked; bankd_worker_main() unblocks them once it has installed its signal handlers. */
	sigemptyset(&sigset);
	sigaddset(&sigset, SIGTERM);
	sigaddset(&sigset, SIGUSR1);
	sigprocmask(SIG_SETMASK, &sigset, NULL);
	/* make sure the worker terminates when the main process goes away */
	prctl(PR_SET_PDEATHSIG, SIGTERM);
	if (getppid() != ppid)
		_exit(1);
	/* hand over the client connection, and nothing else */
	if (fd != BANKD_WORKER_CLIENT_FD && dup2(fd, BANKD_WORKER_CLIENT_FD) < 0)
		_exit(127);
	close_fds_from(BANKD_WORKER_CLIENT_FD + 1);
	/* osmo_fd_register() has set O_NONBLOCK (shared by all duplicates of the fd) and FD_CLOEXEC
	 * (still set if there was no need for dup2()), but the worker needs a blocking socket */
	flags = fcntl(BANKD_WORKER_CLIENT_FD, F_GETFL);
	if (flags < 0 || fcntl(BANKD_WORKER_CLIENT_FD, F_SETFL, flags & ~O_NONBLOCK) < 0 ||
	    fcntl(BANKD_WORKER_CLIENT_FD, F_SETFD, 0) < 0)
		_exit(127);

	execv("/proc/self/exe", (char * const *) argv);
	_exit(127);
}

/* is there a worker process for the given bank slot? */
static bool bankd_bank_slot_busy(struct bankd *bankd, const struct bank_slot *bs)
{
	struct bankd_client *bc = bankd_client_by_worker_slot(bankd, bs);

	if (!bc)
		return false;

	/* This should not happen, as mapping changes and new client connections always terminate
	 * the old worker process.  Be safe and make sure it's going away anyway. */
	if (!bc->term_sent) {
		LOGBC(bc, LOGL_NOTICE, "Bank slot B%u:%u is needed by another client\n", bs->bank_id, bs->slot_nr);
		bankd_client_terminate(bc);
	}

	return true;
}

static struct bankd_slot_state *bankd_slot_state(struct bankd *bankd, const struct bank_slot *bs)
{
	/* guaranteed by bankd_srvc_handle_rx(), which rejects all other mappings */
	OSMO_ASSERT(bs->slot_nr < bankd->srvc.bankd.num_slots);
	return &bankd->slots[bs->slot_nr];
}

/* the worker process of the given client got stuck and had to be killed: leave the slot alone for a while */
static void bankd_slot_backoff_start(struct bankd_client *bc)
{
	struct bankd_slot_state *ss = bankd_slot_state(bc->bankd, &bc->bslot);
	time_t now = monotonic_secs();

	/* start over if the reader has been working for a long time since the last incident */
	if (now - bc->worker_start > SLOT_BACKOFF_MAX)
		ss->backoff = 0;

	ss->backoff = ss->backoff ? OSMO_MIN(ss->backoff * 2, SLOT_BACKOFF_MAX) : SLOT_BACKOFF_MIN;
	ss->backoff_until = now + ss->backoff;

	LOGBC(bc, LOGL_ERROR, "Worker process %d was stuck, the reader of B%u:%u is not responding? "
	      "Not using this bank slot for %us\n", (int) bc->pid, bc->bslot.bank_id, bc->bslot.slot_nr,
	      ss->backoff);
}

/* try to hand over the (identified) client connection to a new worker process */
static void bankd_client_dispatch(struct bankd_client *bc)
{
	struct bankd *bankd = bc->bankd;
	struct bankd_slot_state *ss;
	struct slot_mapping *map;
	const char *reader;
	time_t now;
	pid_t pid;

	OSMO_ASSERT(bc->state == BC_ST_WAIT_ID || bc->state == BC_ST_WAIT_SLOT);

	map = slotmap_by_client(bankd->slotmaps, &bc->clslot);
	if (!map) {
		LOGBC(bc, LOGL_NOTICE, "No slotmap (yet) for client\n");
		bankd_client_reject(bc, ResultCode_cardNotPresent);
		return;
	}
	bc->bslot = map->bank;

	reader = bankd_pcsc_get_slot_name(bankd, &bc->bslot);
	if (!reader) {
		LOGBC(bc, LOGL_ERROR, "No PC/SC reader name configured for B%u:%u, fix your config\n",
		      bc->bslot.bank_id, bc->bslot.slot_nr);
		bankd_client_reject(bc, ResultCode_cardNotPresent);
		return;
	}

	/* There must be at most one worker process per bank slot (reader) at any time */
	if (bankd_bank_slot_busy(bankd, &bc->bslot)) {
		if (bc->state != BC_ST_WAIT_SLOT) {
			LOGBC(bc, LOGL_DEBUG, "Bank slot B%u:%u is still in use, waiting for its worker process "
			      "to terminate\n", bc->bslot.bank_id, bc->bslot.slot_nr);
			bankd_client_set_state(bc, BC_ST_WAIT_SLOT);
		}
		return;
	}

	ss = bankd_slot_state(bankd, &bc->bslot);
	now = monotonic_secs();
	if (now < ss->backoff_until) {
		LOGBC(bc, LOGL_INFO, "Bank slot B%u:%u is not used for another %us, as its reader was not "
		      "responding\n", bc->bslot.bank_id, bc->bslot.slot_nr, (unsigned int) (ss->backoff_until - now));
		bankd_client_reject(bc, ResultCode_cardNotPresent);
		return;
	}

	/* We must not hand over the connection in the middle of an IPA message; we'll be called
	 * again once the message has been received completely (see bankd_client_read_cb()). */
	if (bc->rx_msg) {
		bankd_client_set_state(bc, BC_ST_WAIT_SLOT);
		return;
	}

	pid = bankd_spawn_worker(bankd, bc->ofd.fd, &bc->bslot, &bc->clslot, reader);
	if (pid < 0) {
		LOGBC(bc, LOGL_ERROR, "Unable to spawn worker process: %s\n", strerror(-pid));
		bankd_client_reject(bc, ResultCode_cardNotPresent);
		return;
	}

	LOGBC(bc, LOGL_INFO, "Handing over to worker process %d for B%u:%u (reader '%s')\n",
	      (int) pid, bc->bslot.bank_id, bc->bslot.slot_nr, reader);
	bc->pid = pid;
	bc->worker_start = now;
	bankd_client_set_state(bc, BC_ST_WORKER);

	/* the connection is now owned by the worker process */
	osmo_fd_unregister(&bc->ofd);
	close(bc->ofd.fd);
	bc->ofd.fd = -1;
}

/* re-try to dispatch client connections waiting for a bank slot to become available */
static void bankd_dispatch_waiting(struct bankd *bankd)
{
	struct bankd_client *bc, *bc2;

	llist_for_each_entry_safe(bc, bc2, &bankd->clients, list) {
		if (bc->state == BC_ST_WAIT_SLOT)
			bankd_client_dispatch(bc);
	}
}

static void bankd_reap_workers(struct bankd *bankd)
{
	struct bankd_client *bc;
	int status;
	pid_t pid;

	while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
		bc = bankd_client_by_pid(bankd, pid);
		if (!bc) {
			LOGP(DMAIN, LOGL_NOTICE, "Reaped unknown child process %d\n", (int) pid);
			continue;
		}

		if (WIFEXITED(status)) {
			int rc = WEXITSTATUS(status);
			LOGBC(bc, rc == BW_EXIT_OK || rc == BW_EXIT_NO_CARD ? LOGL_INFO : LOGL_NOTICE,
			      "Worker process %d exited with status %d\n", (int) pid, rc);
			/* the card was opened and the worker didn't get stuck: the reader is fine (again) */
			if (rc == BW_EXIT_OK)
				bankd_slot_state(bankd, &bc->bslot)->backoff = 0;
		} else if (WIFSIGNALED(status)) {
			int sig = WTERMSIG(status);
			LOGBC(bc, bc->term_sent ? LOGL_NOTICE : LOGL_ERROR,
			      "Worker process %d killed by signal %d (%s)\n", (int) pid, sig, strsignal(sig));
			/* either its own watchdog has expired, or it didn't react to SIGTERM */
			if (sig == SIGALRM || (sig == SIGKILL && bc->kill_sent))
				bankd_slot_backoff_start(bc);
		}

		bankd_client_free(bc);
	}

	/* bank slots may have become available */
	bankd_dispatch_waiting(bankd);
}

/* terminate the worker process of the given bank slot, if any */
static void bankd_terminate_worker(struct bankd *bankd, const struct bank_slot *bs)
{
	struct bankd_client *bc = bankd_client_by_worker_slot(bankd, bs);

	if (bc)
		bankd_client_terminate(bc);
}

static void bankd_signal_cb(struct osmo_signalfd *osfd, const struct signalfd_siginfo *fdsi)
{
	struct bankd *bankd = osfd->data;
	struct bankd_client *bc;

	switch (fdsi->ssi_signo) {
	case SIGCHLD:
		bankd_reap_workers(bankd);
		break;
	case SIGUSR1:
		fprintf(stderr, "=== Talloc Report of main process:\n");
		talloc_report_full(g_tall_ctx, stderr);
		talloc_report_full(bankd, stderr);
		/* ask the worker processes to dump their talloc state */
		llist_for_each_entry(bc, &bankd->clients, list) {
			if (bc->state == BC_ST_WORKER)
				kill(bc->pid, SIGUSR1);
		}
		break;
	default:
		break;
	}
}

/***********************************************************************
* bankd core / main process
***********************************************************************/

static void bankd_init(struct bankd *bankd)
{
	g_tall_ctx = talloc_named_const(NULL, 0, "global");
	osmo_init_logging2(g_tall_ctx, &log_info);
	log_set_print_level(osmo_stderr_target, 1);
	log_set_print_category(osmo_stderr_target, 1);
	log_set_print_category_hex(osmo_stderr_target, 0);
	osmo_fsm_log_addr(0);
	log_set_print_tid(osmo_stderr_target, 1);

	/* initialize members of 'bankd' */
	bankd->slotmaps = slotmap_init(bankd);
	INIT_LLIST_HEAD(&bankd->clients);
	bankd->accept_ofd.fd = -1;

	/* set some defaults, overridden by commandline/config */
	bankd->srvc.bankd.bank_id = 1;
	bankd->srvc.bankd.num_slots = 8;

	bankd->comp_id.type = ComponentType_remsimBankd;
	OSMO_STRLCPY_ARRAY(bankd->comp_id.name, g_hostname);
	OSMO_STRLCPY_ARRAY(bankd->comp_id.software, "remsim-bankd");
	OSMO_STRLCPY_ARRAY(bankd->comp_id.sw_version, PACKAGE_VERSION);
	/* FIXME: other members of app_comp_id */

	INIT_LLIST_HEAD(&bankd->pcsc_slot_names);

	bankd->cfg.permit_shared_pcsc = false;
	bankd->cfg.pcsc_timeout = PCSC_TIMEOUT_DEFAULT;
	bankd->cfg.gsmtap_host = NULL;
	bankd->cfg.gsmtap_slot = -1;
	bankd->cfg.log_level = -1;
}

static bool terminate = false;

/* Remove a mapping */
static void bankd_srvc_remove_mapping(struct slot_mapping *map)
{
	struct bank_slot bs = map->bank;

	slotmap_del(g_bankd->slotmaps, map);

	/* kill/reset the respective worker, if any! */
	bankd_terminate_worker(g_bankd, &bs);
}

/* handle incoming messages from server */
static int bankd_srvc_handle_rx(struct rspro_server_conn *srvc, const RsproPDU_t *pdu)
{
	const CreateMappingReq_t *creq = NULL;
	const RemoveMappingReq_t *rreq = NULL;
	struct bankd_client *bc, *bc2;
	struct slot_mapping *map;
	struct bank_slot bs;
	struct client_slot cs;
	RsproPDU_t *resp;

	LOGPFSML(srvc->fi, LOGL_DEBUG, "Rx RSPRO %s\n", rspro_msgt_name(pdu));

	switch (pdu->msg.present) {
	case RsproPDUchoice_PR_connectBankRes:
		if (pdu->msg.choice.connectBankRes.identity.type != ComponentType_remsimServer) {
			LOGPFSML(srvc->fi, LOGL_ERROR, "Server connection to a ComponentType(%ld) != RemsimServer? "
				 "Check your IP/Port configuration\n",
				 pdu->msg.choice.connectBankRes.identity.type);
			osmo_fsm_inst_dispatch(srvc->fi, SRVC_E_DISCONNECT, NULL);
			return -1;
		}
		/* Store 'identity' of server in srvc->peer_comp_id */
		rspro_comp_id_retrieve(&srvc->peer_comp_id, &pdu->msg.choice.connectBankRes.identity);
		osmo_fsm_inst_dispatch(srvc->fi, SRVC_E_CLIENT_CONN_RES, (void *) pdu);
		break;
	case RsproPDUchoice_PR_createMappingReq:
		creq = &pdu->msg.choice.createMappingReq;
		if (creq->bank.bankId != g_bankd->srvc.bankd.bank_id) {
			LOGPFSML(srvc->fi, LOGL_ERROR, "createMapping specifies invalid Bank ID %lu "
				 "(we are %u)\n", creq->bank.bankId, g_bankd->srvc.bankd.bank_id);
			resp = rspro_gen_CreateMappingRes(ResultCode_illegalBankId);
		} else if (creq->bank.slotNr >= g_bankd->srvc.bankd.num_slots) {
			LOGPFSML(srvc->fi, LOGL_ERROR, "createMapping specifies invalid Slot Nr %lu "
				 "(we have %u)\n", creq->bank.slotNr, g_bankd->srvc.bankd.num_slots);
			resp = rspro_gen_CreateMappingRes(ResultCode_illegalSlotId);
		} else {
			rspro2bank_slot(&bs, &creq->bank);
			rspro2client_slot(&cs, &creq->client);

			/* check if slot map exists */
			map = slotmap_by_bank(g_bankd->slotmaps, &bs);
			if (map) {
				if (client_slot_equals(&map->client, &cs)) {
					LOGPFSML(srvc->fi, LOGL_ERROR, "ignoring identical slotmap\n");
					resp = rspro_gen_CreateMappingRes(ResultCode_ok);
					goto send_resp;
				} else {
					LOGPFSML(srvc->fi, LOGL_NOTICE, "slot already connected to client %d:%d. Removing old mapping.\n",
						 map->client.client_id, map->client.slot_nr);
					bankd_srvc_remove_mapping(map);
				}
			}

			/* check if client map exists */
			map = slotmap_by_client(g_bankd->slotmaps, &cs);
			if (map) {
				LOGPFSML(srvc->fi, LOGL_NOTICE, "client already connected to slot %d:%d. Removing old mapping.\n",
					 map->bank.bank_id, map->bank.slot_nr);
				bankd_srvc_remove_mapping(map);
			}

			/* Add a new mapping */
			map = slotmap_add(g_bankd->slotmaps, &bs, &cs, 0);
			if (!map) {
				LOGPFSML(srvc->fi, LOGL_ERROR, "could not create slotmap\n");
				resp = rspro_gen_CreateMappingRes(ResultCode_illegalSlotId);
			} else {
				resp = rspro_gen_CreateMappingRes(ResultCode_ok);
			}
			bankd_dispatch_waiting(g_bankd);
		}
send_resp:
		server_conn_send_rspro(srvc, resp);
		break;
	case RsproPDUchoice_PR_removeMappingReq:
		rreq = &pdu->msg.choice.removeMappingReq;
		if (rreq->bank.bankId != g_bankd->srvc.bankd.bank_id) {
			LOGPFSML(srvc->fi, LOGL_ERROR, "removeMapping specifies invalid Bank ID %lu "
				 "(we are %u)\n", rreq->bank.bankId, g_bankd->srvc.bankd.bank_id);
			resp = rspro_gen_RemoveMappingRes(ResultCode_illegalBankId);
		} else if (rreq->bank.slotNr >= g_bankd->srvc.bankd.num_slots) {
			LOGPFSML(srvc->fi, LOGL_ERROR, "removeMapping specifies invalid Slot Nr %lu "
				 "(we have %u)\n", rreq->bank.slotNr, g_bankd->srvc.bankd.num_slots);
			resp = rspro_gen_RemoveMappingRes(ResultCode_illegalSlotId);
		} else {
			rspro2bank_slot(&bs, &rreq->bank);
			/* Remove a mapping */
			map = slotmap_by_bank(g_bankd->slotmaps, &bs);
			if (!map) {
				LOGPFSML(srvc->fi, LOGL_ERROR, "B(%lu:%lu) could not find to-be-deleted slotmap\n", rreq->bank.bankId, rreq->bank.slotNr);
				resp = rspro_gen_RemoveMappingRes(ResultCode_unknownSlotmap);
			} else {
				rspro2client_slot(&cs, &rreq->client);
				if (!client_slot_equals(&map->client, &cs)) {
					LOGPFSML(srvc->fi, LOGL_NOTICE, "B(%lu:%lu): ClientId in removeMappingReq != map\n", rreq->bank.bankId, rreq->bank.slotNr);
					resp = rspro_gen_RemoveMappingRes(ResultCode_unknownSlotmap);
				} else {
					LOGPFSML(srvc->fi, LOGL_INFO, "B(%lu:%lu): removing slotmap\n", rreq->bank.bankId, rreq->bank.slotNr);
					bankd_srvc_remove_mapping(map);
					resp = rspro_gen_RemoveMappingRes(ResultCode_ok);
				}
			}
		}
		server_conn_send_rspro(srvc, resp);
		break;
	case RsproPDUchoice_PR_resetStateReq:
		/* delete all slotmaps */
		slotmap_del_all(g_bankd->slotmaps);
		/* terminate all workers, as their maps have disappeared */
		llist_for_each_entry_safe(bc, bc2, &g_bankd->clients, list) {
			if (bc->state == BC_ST_WORKER)
				bankd_client_terminate(bc);
		}
		/* send response to server */
		resp = rspro_gen_ResetStateRes(ResultCode_ok);
		server_conn_send_rspro(srvc, resp);
		break;
	default:
		LOGPFSML(srvc->fi, LOGL_ERROR, "Unknown/Unsupported RSPRO PDU type: %u\n",
			 pdu->msg.present);
		return -1;
	}

	return 0;
}

static void printf_help(FILE *out)
{
	fprintf(out,
"  -h --help                    Print this help message\n"
"  -V --version                 Print the version of the program\n"
"  -d --debug option            Enable debug logging (e.g. DMAIN:DST2)\n"
"  -i --server-host A.B.C.D     remsim-server IP address (mandatory)\n"
"  -p --server-port <1-65535>   remsim-server TCP port (default: 9998)\n"
"  -b --bank-id <1-1023>        Bank Identifier of this SIM bank (default: 1)\n"
"  -n --num-slots <1-1023>      Number of Slots in this SIM bank (default: 8)\n"
"  -I --bind-ip A.B.C.D         Local IP address to bind for incoming client\n"
"                               connections (default: INADDR_ANY)\n"
"  -P --bind-port <1-65535>		Local TCP port to bind for incoming client\n"
"                               connections (default: 9999)\n"
"  -s --permit-shared-pcsc      Permit SHARED access to PC/SC readers (default: exclusive)\n"
"  -t --pcsc-timeout <0-3600>   Kill a worker process if a PC/SC operation takes longer than\n"
"                               this many seconds; 0 to disable (default: 30)\n"
"  -g --gsmtap-ip A.B.C.D       Enable GSMTAP and send APDU traces to given IP\n"
"  -G --gsmtap-slot <0-1023>    Limit tracing to given bank slot, only (default: all slots)\n"
"  -L --disable-color           Disable colors for logging to stderr\n"
"  -T --timestamp               Prefix every log line with a timestamp\n"
"  -e --log-level number        Set a global loglevel.\n"
	      );
}

static int g_bind_port = 9999;
static char *g_bind_ip = NULL;

static void handle_options(int argc, char **argv)
{
	while (1) {
		int option_index = 0, c;
		static const struct option long_options[] = {
			{ "help", 0, 0, 'h' },
			{ "version", 0, 0, 'V' },
			{ "debug", 1, 0, 'd' },
			{ "server-host", 1, 0, 'i' },
			{ "server-port", 1, 0, 'p' },
			{ "bank-id", 1, 0, 'b' },
			{ "num-slots", 1, 0, 'n' },
			{ "component-name", 1, 0, 'N' },
			{ "bind-ip", 1, 0, 'I' },
			{ "bind-port", 1, 0, 'P' },
			{ "permit-shared-pcsc", 0, 0, 's' },
			{ "pcsc-timeout", 1, 0, 't' },
			{ "gsmtap-ip", 1, 0, 'g' },
			{ "gsmtap-slot", 1, 0, 'G' },
			{ "disable-color", 0, 0, 'L' },
			{ "timestamp", 0, 0, 'T' },
			{ "log-level", 1, 0, 'e' },
			{ 0, 0, 0, 0 }
		};

		c = getopt_long(argc, argv, "hVd:i:p:b:n:N:I:P:st:g:G:LTe:", long_options, &option_index);
		if (c == -1)
			break;

		switch (c) {
		case 'h':
			printf_help(stdout);
			exit(0);
			break;
		case 'V':
			printf("osmo-remsim-bankd version %s\n", VERSION);
			exit(0);
			break;
		case 'd':
			log_parse_category_mask(osmo_stderr_target, optarg);
			g_bankd->cfg.log_mask = optarg;
			break;
		case 'i':
			g_bankd->srvc.server_host = optarg;
			break;
		case 'p':
			g_bankd->srvc.server_port = atoi(optarg);
			break;
		case 'b':
			g_bankd->srvc.bankd.bank_id = atoi(optarg);
			break;
		case 'n':
			g_bankd->srvc.bankd.num_slots = atoi(optarg);
			break;
		case 'N':
			OSMO_STRLCPY_ARRAY(g_bankd->srvc.own_comp_id.name, optarg);
			break;
		case 'I':
			g_bind_ip = optarg;
			break;
		case 'P':
			g_bind_port = atoi(optarg);
			break;
		case 's':
			g_bankd->cfg.permit_shared_pcsc = true;
			break;
		case 't':
			if (osmo_str_to_int(&g_bankd->cfg.pcsc_timeout, optarg, 10, 0, 3600) < 0) {
				fprintf(stderr, "Invalid PC/SC timeout '%s'\n", optarg);
				exit(2);
			}
			break;
		case 'g':
			g_bankd->cfg.gsmtap_host = optarg;
			break;
		case 'G':
			g_bankd->cfg.gsmtap_slot = atoi(optarg);
			break;
		case 'L':
			log_set_use_color(osmo_stderr_target, 0);
			g_bankd->cfg.log_disable_color = true;
			break;
		case 'T':
			log_set_print_timestamp(osmo_stderr_target, 1);
			g_bankd->cfg.log_timestamp = true;
			break;
		case 'e':
			log_set_log_level(osmo_stderr_target, atoi(optarg));
			g_bankd->cfg.log_level = atoi(optarg);
			break;
		case '?':
			/* unsupported/unrecognized argument */
			exit(2);
			break;
		default:
			break;
		}
	}

	if (argc > optind) {
		while (optind < argc)
			fprintf(stderr, "Unsupported positional arguments on command line %s\n", argv[optind++]);
		exit(2);
	}
}

int main(int argc, char **argv)
{
	struct rspro_server_conn *srvc;
	sigset_t sigset;
	int rc;

	/* are we a worker process, spawned by bankd_spawn_worker()? */
	if (argc > 1 && !strcmp(argv[1], "--worker"))
		return bankd_worker_main(argc, argv);

	g_bankd = talloc_zero(NULL, struct bankd);
	OSMO_ASSERT(g_bankd);

	if (gethostname(g_hostname, sizeof(g_hostname)) < 0)
		OSMO_STRLCPY_ARRAY(g_hostname, "unknown");

	bankd_init(g_bankd);

	srvc = &g_bankd->srvc;
	srvc->server_host = NULL;
	srvc->server_port = 9998;
	srvc->handle_rx = bankd_srvc_handle_rx;
	srvc->own_comp_id.type = ComponentType_remsimBankd;
	OSMO_STRLCPY_ARRAY(srvc->own_comp_id.name, g_hostname);
	OSMO_STRLCPY_ARRAY(srvc->own_comp_id.software, "remsim-bankd");
	OSMO_STRLCPY_ARRAY(srvc->own_comp_id.sw_version, PACKAGE_VERSION);

	handle_options(argc, argv);

	if (!srvc->server_host) {
		fprintf(stderr, "ERROR: You must specify the host name / IP of the remsim-server to which "
			"the bankd shall connect to\n\n");
		printf_help(stderr);
		exit(2);
	}

	g_bankd->slots = talloc_zero_array(g_bankd, struct bankd_slot_state, srvc->bankd.num_slots);
	OSMO_ASSERT(g_bankd->slots);

	signal(SIGPIPE, SIG_IGN);

	/* SIGCHLD (worker process terminated) and SIGUSR1 (talloc report) are
	 * handled synchronously in the main loop, via a signalfd */
	sigemptyset(&sigset);
	sigaddset(&sigset, SIGCHLD);
	sigaddset(&sigset, SIGUSR1);
	sigprocmask(SIG_BLOCK, &sigset, NULL);
	if (!osmo_signalfd_setup(g_bankd, sigset, bankd_signal_cb, g_bankd)) {
		fprintf(stderr, "Unable to set up signalfd: %s\n", strerror(errno));
		exit(1);
	}

	LOGP(DMAIN, LOGL_INFO, "Reading PCSC slots...\n");
	rc = bankd_pcsc_read_slotnames(g_bankd, "bankd_pcsc_slots.csv");
	if (rc) {
		fprintf(stderr, "ERROR: failed reading bankd_pcsc_slots.csv file\n");
		exit(1);
	}

	/* Connection towards remsim-server */
	rc = server_conn_fsm_alloc(g_bankd, srvc);
	if (rc < 0) {
		fprintf(stderr, "Unable to create Server conn FSM: %s\n", strerror(errno));
		exit(1);
	}
	osmo_fsm_inst_dispatch(srvc->fi, SRVC_E_ESTABLISH, NULL);

	/* create listening socket for inbound client connections */
	LOGP(DMAIN, LOGL_INFO, "Initiating listen TCP socket at %s:%d\n",
	     g_bind_ip ? g_bind_ip : "INADDR_ANY", g_bind_port);
	rc = osmo_sock_init(AF_INET, SOCK_STREAM, IPPROTO_TCP, g_bind_ip, g_bind_port, OSMO_SOCK_F_BIND);
	if (rc < 0) {
		fprintf(stderr, "Unable to create TCP socket at %s:%d: %s\n",
			g_bind_ip ? g_bind_ip : "INADDR_ANY", g_bind_port, strerror(errno));
		exit(1);
	}
	osmo_timer_setup(&g_bankd->accept_timer, bankd_accept_timer_cb, g_bankd);
	osmo_fd_setup(&g_bankd->accept_ofd, rc, OSMO_FD_READ, bankd_accept_cb, g_bankd, 0);
	if (osmo_fd_register(&g_bankd->accept_ofd) < 0) {
		fprintf(stderr, "Unable to register TCP socket\n");
		exit(1);
	}

	/* check if gsmtap can be initialized; the worker processes do the actual tracing */
	if (g_bankd->cfg.gsmtap_host) {
		LOGP(DMAIN, LOGL_INFO, "Initiating GSMTAP\n");
		rc = bankd_gsmtap_init(g_bankd->cfg.gsmtap_host);
		if (rc < 0) {
			fprintf(stderr, "Unable to open GSMTAP\n");
			exit(1);
		}
	}

	while (!terminate) {
		osmo_select_main(0);
	}
	LOGP(DMAIN, LOGL_NOTICE, "Terminated\n");
	talloc_free(g_bankd);
	exit(0);
}
