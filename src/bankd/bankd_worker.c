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
#include <getopt.h>

#include <sys/socket.h>
#include <sys/prctl.h>
#include <sys/select.h>
#include <netdb.h>

#include <osmocom/core/linuxlist.h>
#include <osmocom/core/logging.h>
#include <osmocom/core/application.h>
#include <osmocom/core/utils.h>

#include <osmocom/gsm/ipa.h>
#include <osmocom/gsm/protocol/ipaccess.h>

#include <asn_application.h>
#include <osmocom/rspro/RsproPDU.h>

#include "asn1c_helpers.h"
#include "bankd.h"
#include "debug.h"
#include "rspro_util.h"
#include "gsmtap.h"

/* how long (seconds) may it take a worker to terminate after receiving SIGTERM.  This is
 * a safety net, so it must be longer than WORKER_TERM_TIMEOUT of the main process. */
#define WORKER_EXIT_TIMEOUT	5

/* special return codes, indicating an orderly termination of the worker */
#define WORKER_RC_TERMINATED	-23	/* main process asked us to terminate */
#define WORKER_RC_DISCONNECTED	-24	/* client closed the connection */

/***********************************************************************
 * bankd worker process
 *
 * A worker process is spawned by the main bankd process for each client
 * connection, once the client has identified itself and a slot mapping
 * exists.  It inherits the client connection as BANKD_WORKER_CLIENT_FD and
 * gets everything else it needs via command line arguments.  It terminates
 * once the client connection is gone, or on SIGTERM (e.g. the mapping has
 * been removed).
 ***********************************************************************/

static struct bankd_worker *g_worker;

/* set by the SIGTERM handler: the main process wants us to terminate */
static volatile sig_atomic_t g_terminate = 0;

struct value_string worker_state_names[] = {
	{ BW_ST_CONN_CLIENT_MAPPED,	"CONN_CLIENT_MAPPED" },
	{ BW_ST_CONN_CLIENT_MAPPED_CARD,"CONN_CLIENT_MAPPED_CARD" },
	{ 0, NULL }
};

static int worker_send_rspro(struct bankd_worker *worker, RsproPDU_t *pdu);

static void worker_set_state(struct bankd_worker *worker, enum bankd_worker_state new_state, bool quiet)
{
	if (!quiet)
		LOGW(worker, "Changing state to %s\n", get_value_string(worker_state_names, new_state));
	worker->state = new_state;
	worker->timeout = 0;
}

static void worker_set_state_timeout(struct bankd_worker *worker, enum bankd_worker_state new_state,
				     unsigned int timeout_secs)
{
	LOGW(worker, "Changing state to %s (timeout=%u)\n",
		get_value_string(worker_state_names, new_state), timeout_secs);
	worker->state = new_state;
	worker->timeout = timeout_secs;
}

/* signal handler for receiving SIGTERM from the main process */
static void handle_sig_term(int sig)
{
	/* DO NOT LOG ANYTHING HERE, IT WILL DEADLOCK WITH THE osmo_log_tgt_mutex */
	g_terminate = 1;
	/* If we're stuck in a PC/SC call, nobody is going to check g_terminate.  Normally the main
	 * process would send us SIGKILL, but it may be gone already (see PR_SET_PDEATHSIG).  Make
	 * sure that we don't stay around forever: the default action of SIGALRM is to terminate. */
	alarm(WORKER_EXIT_TIMEOUT);
}

/* (Re-)start the watchdog timer, or stop it if 'timeout_secs' is 0.  There is no SIGALRM handler,
 * so the kernel terminates this process if the timer expires: that's the only way to get out of a
 * PC/SC call that never returns.  The main process finds out about the reason when reaping us. */
static void worker_watchdog_set(unsigned int timeout_secs)
{
	alarm(timeout_secs);
	/* There is only one such timer per process: do not postpone (or cancel) the one started by
	 * handle_sig_term().  If SIGTERM is received after this check, the handler overrides ours. */
	if (g_terminate)
		alarm(WORKER_EXIT_TIMEOUT);
}

/* Wrappers for the driver operations, all of which may block forever */

static int worker_drv_open_card(struct bankd_worker *worker)
{
	int rc;

	worker_watchdog_set(worker->bankd->cfg.pcsc_timeout);
	rc = worker->ops->open_card(worker);
	worker_watchdog_set(0);
	return rc;
}

static int worker_drv_reset_card(struct bankd_worker *worker, bool cold_reset)
{
	int rc;

	worker_watchdog_set(worker->bankd->cfg.pcsc_timeout);
	rc = worker->ops->reset_card(worker, cold_reset);
	worker_watchdog_set(0);
	return rc;
}

static int worker_drv_transceive(struct bankd_worker *worker, const uint8_t *out, size_t out_len,
				 uint8_t *in, size_t *in_len)
{
	int rc;

	worker_watchdog_set(worker->bankd->cfg.pcsc_timeout);
	rc = worker->ops->transceive(worker, out, out_len, in, in_len);
	worker_watchdog_set(0);
	return rc;
}

static void worker_drv_cleanup(struct bankd_worker *worker)
{
	worker_watchdog_set(worker->bankd->cfg.pcsc_timeout);
	worker->ops->cleanup(worker);
	worker_watchdog_set(0);
}

/* signal handler for receiving SIGUSR1 (forwarded by the main process) */
static void handle_sig_usr1(int sig)
{
	OSMO_ASSERT(sig == SIGUSR1);
	/* FIXME: WE SHOULD NOT LOG ANYTHING HERE, IT WILL DEADLOCK WITH THE osmo_log_tgt_mutex */
	fprintf(stderr, "=== Talloc Report of %s\n", g_worker->name);
	talloc_report_full(g_worker->tall_ctx, stderr);
}

static int worker_open_card(struct bankd_worker *worker)
{
	int rc;

	OSMO_ASSERT(worker->state == BW_ST_CONN_CLIENT_MAPPED);
	OSMO_ASSERT(worker->reader.name);

	rc = worker_drv_open_card(worker);
	if (rc < 0)
		return rc;

	worker_set_state(worker, BW_ST_CONN_CLIENT_MAPPED_CARD, false);
	/* FIXME: notify client about this state change */

	return 0;
}


/* Wait for the client socket to become readable.  Fails with EINTR if a signal was received, or if we
 * have already been asked to terminate.  SIGTERM is blocked between checking g_terminate and waiting:
 * otherwise we might not notice it, as no system call would be interrupted. */
static int wait_for_client_or_timeout(struct bankd_worker *worker, unsigned int timeout_secs)
{
	struct timespec tout = { timeout_secs, 0 };
	int fd = worker->client.fd;
	sigset_t block, orig;
	fd_set readset;
	int rc, err;

	FD_ZERO(&readset);
	FD_SET(fd, &readset);

	sigemptyset(&block);
	sigaddset(&block, SIGTERM);
	sigprocmask(SIG_BLOCK, &block, &orig);
	if (g_terminate) {
		rc = -1;
		err = EINTR;
	} else {
		rc = pselect(fd + 1, &readset, NULL, NULL, timeout_secs ? &tout : NULL, &orig);
		err = errno;
	}
	sigprocmask(SIG_SETMASK, &orig, NULL);

	errno = err;
	return rc;
}

/* blocking recv of exactly 'len' bytes from the client socket.  Returns 'len' on
 * success, a smaller non-negative value if the peer closed the connection,
 * WORKER_RC_TERMINATED if we have been asked to terminate meanwhile,
 * WORKER_RC_DISCONNECTED if the connection was reset or timed out (see
 * bankd_client_set_keepalive()), or a different negative value on error. */
static int blocking_recv_exact(struct bankd_worker *worker, uint8_t *buf, unsigned int len)
{
	unsigned int received = 0;
	int rc;

	while (received < len) {
		/* don't block in recv(), see wait_for_client_or_timeout() */
		rc = wait_for_client_or_timeout(worker, 0);
		if (rc > 0)
			rc = recv(worker->client.fd, buf + received, len - received, 0);
		if (rc < 0) {
			switch (errno) {
			case EINTR:
				if (g_terminate)
					return WORKER_RC_TERMINATED;
				continue;
			case ECONNRESET:
			case ETIMEDOUT:
			case EHOSTUNREACH:
			case ENETUNREACH:
				LOGW(worker, "Connection to client lost: %s\n", strerror(errno));
				return WORKER_RC_DISCONNECTED;
			default:
				LOGW(worker, "Error reading from client: %s\n", strerror(errno));
				return rc;
			}
		} else if (rc == 0)
			break; /* connection closed by peer */
		received += rc;
	}

	return received;
}

static int blocking_ipa_read(struct bankd_worker *worker, uint8_t *buf, unsigned int buf_size)
{
	struct ipaccess_head *hh;
	uint16_t len;
	int needed, rc;

	if (buf_size < sizeof(*hh))
		return -1;

	hh = (struct ipaccess_head *) buf;

	/* 1) blocking recv from the socket (IPA header) */
	rc = blocking_recv_exact(worker, buf, sizeof(*hh));
	if (rc < 0)
		return rc;
	else if (rc == 0)
		return WORKER_RC_DISCONNECTED;
	else if (rc < sizeof(*hh))
		return -2;

	len = ntohs(hh->len);
	if (sizeof(*hh) + len > buf_size) {
		LOGW(worker, "IPA message too long (%u + %u > %u bytes)\n",
		     (unsigned int) sizeof(*hh), len, buf_size);
		return -8;
	}
	needed = len; //- sizeof(*hh);

	/* 2) blocking recv from the socket (payload) */
	rc = blocking_recv_exact(worker, buf + sizeof(*hh), needed);
	if (rc < 0)
		return rc;
	else if (rc < needed)
		return -3;

	return len;
}

static int worker_send_rspro(struct bankd_worker *worker, RsproPDU_t *pdu)
{
	struct msgb *msg = rspro_enc_msg(pdu);
	int rc;

	if (!msg) {
		ASN_STRUCT_FREE(asn_DEF_RsproPDU, pdu);
		LOGW(worker, "error encoding RSPRO\n");
		return -1;
	}

	msg->l2h = msg->data;
	/* prepend the header */
	ipa_prepend_header_ext(msg, IPAC_PROTO_EXT_RSPRO);
	ipa_prepend_header(msg, IPAC_PROTO_OSMO);

	/* actually send it through the socket; a blocking write() may still
	 * transfer less than requested, e.g. if interrupted by a signal */
	while (msgb_length(msg) > 0) {
		rc = write(worker->client.fd, msgb_data(msg), msgb_length(msg));
		if (rc == -1 && errno == EINTR)
			continue;
		if (rc <= 0) {
			LOGW(worker, "error during write (%u bytes remaining): %s\n",
			     msgb_length(msg), rc < 0 ? strerror(errno) : "no progress");
			break;
		}
		msgb_pull(msg, rc);
	}
	rc = (msgb_length(msg) == 0) ? 0 : -1;

	msgb_free(msg);

	return rc;
}

/* inform the remote end (client) about the (new) ATR */
static int worker_send_atr(struct bankd_worker *worker)
{
	RsproPDU_t *set_atr;
	set_atr = rspro_gen_SetAtrReq(worker->client.clslot.client_id,
				      worker->client.clslot.slot_nr,
				      worker->card.atr, worker->card.atr_len);

	/* trace ATR to GSMTAP, if configured */
	if (g_bankd->cfg.gsmtap_host && (g_bankd->cfg.gsmtap_slot == -1 ||
		g_bankd->cfg.gsmtap_slot == worker->slot.slot_nr)) {
		bankd_gsmtap_send_apdu(GSMTAP_SIM_ATR, worker->card.atr, worker->card.atr_len,
			NULL, 0);
	}

	if (!set_atr)
		return -1;
	return worker_send_rspro(worker, set_atr);
}

/* The client's connectClientReq has already been handled by the main process, which then
 * spawned us.  Try to open the card and send the connectClientRes (and the ATR) to the client. */
static int worker_handle_connect(struct bankd_worker *worker)
{
	RsproPDU_t *resp = NULL;
	e_ResultCode res;
	int rc;

	worker_set_state_timeout(worker, BW_ST_CONN_CLIENT_MAPPED, 10);

	if (worker_open_card(worker) >= 0)
		res = ResultCode_ok;
	else
		res = ResultCode_cardNotPresent;

	resp = rspro_gen_ConnectClientRes(&worker->bankd->comp_id, res);
	rc = worker_send_rspro(worker, resp);
	if (rc < 0)
		return rc;

	if (res == ResultCode_ok)
		rc = worker_send_atr(worker);

	return rc;
}

static int worker_handle_tpduModemToCard(struct bankd_worker *worker, const RsproPDU_t *pdu)
{
	const struct TpduModemToCard *mdm2sim = &pdu->msg.choice.tpduModemToCard;
	uint8_t rx_buf[1024];
	size_t rx_buf_len = sizeof(rx_buf);
	RsproPDU_t *pdu_resp;
	struct client_slot clslot;
	struct bank_slot bslot;
	int rc;

	LOGW(worker, "Rx RSPRO tpduModemToCard(%s)\n",
	     osmo_hexdump_nospc(mdm2sim->data.buf, mdm2sim->data.size));

	if (worker->state != BW_ST_CONN_CLIENT_MAPPED_CARD) {
		LOGW(worker, "Unexpected tpduModemToCaard\n");
		return -104;
	}

	/* Validate that toBankSlot / fromClientSlot match our expectations */
	rspro2client_slot(&clslot, &mdm2sim->fromClientSlot);
	rspro2bank_slot(&bslot, &mdm2sim->toBankSlot);
	if (!bank_slot_equals(&worker->slot, &bslot)) {
		LOGW(worker, "Unexpected BankSlot %u:%u in tpduModemToCard\n",
			bslot.bank_id, bslot.slot_nr);
		return -105;
	}
	if (!client_slot_equals(&worker->client.clslot, &clslot)) {
		LOGW(worker, "Unexpected ClientSlot %u:%u in tpduModemToCard\n",
			clslot.client_id, clslot.slot_nr);
		return -106;
	}

	if (mdm2sim->data.size < 5 || mdm2sim->data.size > 260) {
		LOGW(worker, "Illegal TPDU length %u octets, not passing to driver/reader\n",
		     mdm2sim->data.size);
		return -107;
	}

	rc = worker_drv_transceive(worker, mdm2sim->data.buf, mdm2sim->data.size,
				   rx_buf, &rx_buf_len);
	if (rc < 0)
		return rc;

	LOGW(worker, "Tx RSPRO tpduCardToModem(%s)\n", osmo_hexdump_nospc(rx_buf, rx_buf_len));
	/* encode response PDU and send it */
	pdu_resp = rspro_gen_TpduCard2Modem(&mdm2sim->toBankSlot, &mdm2sim->fromClientSlot,
					    rx_buf, rx_buf_len);
	worker_send_rspro(worker, pdu_resp);

	/* trace APDU to GSMTAP, if configured */
	if (g_bankd->cfg.gsmtap_host && (g_bankd->cfg.gsmtap_slot == -1 ||
		g_bankd->cfg.gsmtap_slot == worker->slot.slot_nr)) {
		bankd_gsmtap_send_apdu(GSMTAP_SIM_APDU, mdm2sim->data.buf, mdm2sim->data.size, rx_buf,
			rx_buf_len);
	}
	return 0;
}

static int worker_handle_clientSlotStatusInd(struct bankd_worker *worker, const RsproPDU_t *pdu)
{
	const struct ClientSlotStatusInd *cssi = &pdu->msg.choice.clientSlotStatusInd;
	const struct SlotPhysStatus *sps = &cssi->slotPhysStatus;
	int rc = 0;

	LOGW(worker, "Rx RSPRO clientSlotStatusInd(RST=%s, VCC=%s, CLK=%s)\n",
		sps->resetActive ? "ACTIVE" : "INACTIVE",
		sps->vccPresent ? *sps->vccPresent ? "PRESENT" : "ABSENT" : "NULL",
		sps->clkActive ? *sps->clkActive ? "ACTIVE" : "INACTIVE" : "NULL");

	/* perform cold or warm reset */
	if (sps->vccPresent && *sps->vccPresent == 0) {
		/* VCC is not present */

		if (worker->last_vccPresent) {
			/* falling edge detected on VCC; perform cold reset */
			rc = worker_drv_reset_card(worker, true);
		}
	} else if (sps->resetActive) {
		if (!worker->last_resetActive) {
			/* VCC is present (or not reported) and rising edge detected on reset; perform warm reset */
			rc = worker_drv_reset_card(worker, false);
		}
	}

	/* update last known states */
	if (sps->vccPresent) {
		worker->last_vccPresent = *sps->vccPresent != 0;
	}

	worker->last_resetActive = sps->resetActive != 0;

	return rc;
}

/* handle one incoming RSPRO message from a client inside a worker process */
static int worker_handle_rspro(struct bankd_worker *worker, const RsproPDU_t *pdu)
{
	int rc = -100;

	switch (pdu->msg.present) {
	case RsproPDUchoice_PR_connectClientReq:
		/* already handled by the main process before spawning us */
		LOGW(worker, "Unexpected connectClientReq\n");
		rc = -102;
		break;
	case RsproPDUchoice_PR_tpduModemToCard:
		rc = worker_handle_tpduModemToCard(worker, pdu);
		break;
	case RsproPDUchoice_PR_clientSlotStatusInd:
		rc = worker_handle_clientSlotStatusInd(worker, pdu);
		rc = 0;
		break;
	case RsproPDUchoice_PR_setAtrRes:
		LOGW(worker, "Rx RSPRO %s\n", rspro_msgt_name(pdu));
		rc = 0;
		break;
	default:
		LOGW(worker, "Rx RSPRO %s (unhandled)\n", rspro_msgt_name(pdu));
		rc = -101;
		break;
	}

	return rc;
}

/* body of the main transceive loop */
static int worker_transceive_loop(struct bankd_worker *worker)
{
	struct ipaccess_head *hh;
	struct ipaccess_head_ext *hh_ext;
	uint8_t buf[65536]; /* maximum length expressed in 16bit length field */
	asn_dec_rval_t rval;
	int data_len, rc;
	RsproPDU_t *pdu = NULL;

restart_wait:
	rc = wait_for_client_or_timeout(worker, worker->timeout);
	if (rc == -1 && errno == EINTR) {
		if (g_terminate)
			return WORKER_RC_TERMINATED;
		goto restart_wait;
	} else if (rc < 0)
		return rc;
	else if (rc == 0) {
		/* TIMEOUT case */
		switch (worker->state) {
		case BW_ST_CONN_CLIENT_MAPPED:
			/* re-check if reader/card can be opened meanwhile? */
			rc = worker_open_card(worker);
			break;
		default:
			OSMO_ASSERT(0);
		}
		if (rc == 0)
			worker_send_atr(worker);
		/* return early, so we do another select rather than the blocking read below */
		return 0;
	};

	/* 1) blocking read of entire IPA message from the socket */
	rc = blocking_ipa_read(worker, buf, sizeof(buf));
	if (rc < 0)
		return rc;
	data_len = rc;

	hh = (struct ipaccess_head *) buf;
	if (hh->proto != IPAC_PROTO_OSMO && hh->proto != IPAC_PROTO_IPACCESS) {
		LOGW(worker, "Received unsupported IPA protocol != OSMO: 0x%02x\n", hh->proto);
		return -4;
	}

	if (hh->proto == IPAC_PROTO_IPACCESS) {
		if (data_len < 1) {
			LOGW(worker, "Received IPA CCM message without payload\n");
			return -5;
		}
		switch (hh->data[0]) {
		case IPAC_MSGT_PING:
			return ipa_ccm_send_pong(worker->client.fd);
		case IPAC_MSGT_ID_ACK:
			return ipa_ccm_send_id_ack(worker->client.fd);
		default:
			LOGW(worker, "IPA CCM 0x%02x not implemented yet\n", hh->data[0]);
			break;
		}
		return 0;
	}

	hh_ext = (struct ipaccess_head_ext *) hh->data;
	if (data_len < sizeof(*hh_ext)) {
		LOGW(worker, "Received short message\n");
		return -5;
	}
	data_len -= sizeof(*hh_ext);
	if (hh_ext->proto != IPAC_PROTO_EXT_RSPRO) {
		LOGW(worker, "Received unsupported IPA EXT protocol != RSPRO: 0x%02x\n", hh_ext->proto);
		return -6;
	}

	/* 2) ASN1 BER decode of the message */
	rval = ber_decode(NULL, &asn_DEF_RsproPDU, (void **) &pdu, hh_ext->data, data_len);
	if (rval.code != RC_OK) {
		LOGW(worker, "Error during BER decode of RSPRO\n");
		return -7;
	}

	/* 3) handling of the message, possibly resulting in PCSC commands */
	rc = worker_handle_rspro(worker, pdu);
	ASN_STRUCT_FREE(asn_DEF_RsproPDU, pdu);
	if (rc < 0) {
		LOGW(worker, "Error handling RSPRO\n");
		return rc;
	}

	/* everything OK if we reach here */
	return 0;
}

/* obtain an ascii representation of the client IP/port */
static int worker_client_addrstr(char *out, unsigned int outlen, const struct bankd_worker *worker)
{
	char hostbuf[32], portbuf[32];
	int rc;

	rc = getnameinfo((const struct sockaddr *)&worker->client.peer_addr,
			 worker->client.peer_addr_len, hostbuf, sizeof(hostbuf),
			 portbuf, sizeof(portbuf), NI_NUMERICHOST | NI_NUMERICSERV);
	if (rc != 0) {
		out[0] = '\0';
		return -1;
	}
	snprintf(out, outlen, "%s:%s", hostbuf, portbuf);
	return 0;
}

static int parse_slot(const char *str, uint16_t *a, uint16_t *b)
{
	unsigned int x, y;
	char c;

	if (sscanf(str, "%u:%u%c", &x, &y, &c) != 2 || x > 0xffff || y > 0xffff)
		return -EINVAL;
	*a = x;
	*b = y;
	return 0;
}

/* worker process main function, called from main() for 'osmo-remsim-bankd --worker ...' */
int bankd_worker_main(int argc, char **argv)
{
	struct bankd_worker *worker;
	struct sigaction sa;
	char hostname[256];
	char buf[128];
	void *tall_ctx;
	bool card_opened;
	int rc;

	tall_ctx = talloc_named_const(NULL, 0, "bankd-worker");
	OSMO_ASSERT(tall_ctx);
	talloc_asn1_ctx = talloc_named_const(tall_ctx, 0, "asn1");

	osmo_init_logging2(tall_ctx, &log_info);
	log_set_print_level(osmo_stderr_target, 1);
	log_set_print_category(osmo_stderr_target, 1);
	log_set_print_category_hex(osmo_stderr_target, 0);
	log_set_print_tid(osmo_stderr_target, 1);

	g_bankd = talloc_zero(tall_ctx, struct bankd);
	OSMO_ASSERT(g_bankd);
	INIT_LLIST_HEAD(&g_bankd->clients);
	INIT_LLIST_HEAD(&g_bankd->pcsc_slot_names);
	g_bankd->cfg.gsmtap_slot = -1;

	if (gethostname(hostname, sizeof(hostname)) < 0)
		OSMO_STRLCPY_ARRAY(hostname, "unknown");
	g_bankd->comp_id.type = ComponentType_remsimBankd;
	OSMO_STRLCPY_ARRAY(g_bankd->comp_id.name, hostname);
	OSMO_STRLCPY_ARRAY(g_bankd->comp_id.software, "remsim-bankd");
	OSMO_STRLCPY_ARRAY(g_bankd->comp_id.sw_version, PACKAGE_VERSION);

	worker = talloc_zero(tall_ctx, struct bankd_worker);
	OSMO_ASSERT(worker);
	worker->bankd = g_bankd;
	worker->tall_ctx = tall_ctx;
	worker->ops = &pcsc_driver_ops;
	worker->last_vccPresent = true; /* allow cold reset should first indication be false */
	worker->last_resetActive = false; /* allow warm reset should first indication be true */
	worker->client.fd = BANKD_WORKER_CLIENT_FD;
	worker->slot.bank_id = 0xffff;
	worker->slot.slot_nr = 0xffff;
	g_worker = worker;

	/* parse the arguments given to us by the main process */
	while (1) {
		int option_index = 0, c;
		static const struct option long_options[] = {
			{ "worker", 0, 0, 'W' },
			{ "bank-slot", 1, 0, 'B' },
			{ "client-slot", 1, 0, 'C' },
			{ "reader", 1, 0, 'R' },
			{ "debug", 1, 0, 'd' },
			{ "permit-shared-pcsc", 0, 0, 's' },
			{ "pcsc-timeout", 1, 0, 't' },
			{ "gsmtap-ip", 1, 0, 'g' },
			{ "gsmtap-slot", 1, 0, 'G' },
			{ "disable-color", 0, 0, 'L' },
			{ "timestamp", 0, 0, 'T' },
			{ "log-level", 1, 0, 'e' },
			{ 0, 0, 0, 0 }
		};

		c = getopt_long(argc, argv, "", long_options, &option_index);
		if (c == -1)
			break;

		switch (c) {
		case 'W':
			break;
		case 'B':
			if (parse_slot(optarg, &worker->slot.bank_id, &worker->slot.slot_nr) < 0) {
				fprintf(stderr, "Invalid bank slot '%s'\n", optarg);
				exit(BW_EXIT_USAGE);
			}
			break;
		case 'C':
			if (parse_slot(optarg, &worker->client.clslot.client_id,
				       &worker->client.clslot.slot_nr) < 0) {
				fprintf(stderr, "Invalid client slot '%s'\n", optarg);
				exit(BW_EXIT_USAGE);
			}
			break;
		case 'R':
			worker->reader.name = talloc_strdup(tall_ctx, optarg);
			break;
		case 'd':
			log_parse_category_mask(osmo_stderr_target, optarg);
			break;
		case 's':
			g_bankd->cfg.permit_shared_pcsc = true;
			break;
		case 't':
			g_bankd->cfg.pcsc_timeout = atoi(optarg);
			break;
		case 'g':
			g_bankd->cfg.gsmtap_host = talloc_strdup(g_bankd, optarg);
			break;
		case 'G':
			g_bankd->cfg.gsmtap_slot = atoi(optarg);
			break;
		case 'L':
			log_set_use_color(osmo_stderr_target, 0);
			break;
		case 'T':
			log_set_print_timestamp(osmo_stderr_target, 1);
			break;
		case 'e':
			log_set_log_level(osmo_stderr_target, atoi(optarg));
			break;
		default:
			exit(BW_EXIT_USAGE);
		}
	}

	if (!worker->reader.name || worker->slot.bank_id == 0xffff) {
		fprintf(stderr, "Worker process started without bank slot or reader name\n");
		exit(BW_EXIT_USAGE);
	}

	worker->num = worker->slot.slot_nr;
	worker->name = talloc_asprintf(tall_ctx, "bankd-worker(B%u:%u)",
				       worker->slot.bank_id, worker->slot.slot_nr);
	/* set the process name, as visible in ps/top (truncated to 15 characters) */
	snprintf(buf, sizeof(buf), "bankd-w%u:%u", worker->slot.bank_id, worker->slot.slot_nr);
	prctl(PR_SET_NAME, buf, 0, 0, 0);

	/* install signal handlers; SIGTERM without SA_RESTART, so that blocking
	 * select()/recv() calls return EINTR and we can terminate gracefully */
	memset(&sa, 0, sizeof(sa));
	sigemptyset(&sa.sa_mask);
	sa.sa_handler = handle_sig_term;
	sigaction(SIGTERM, &sa, NULL);
	sa.sa_handler = handle_sig_usr1;
	sigaction(SIGUSR1, &sa, NULL);
	sa.sa_handler = SIG_IGN;
	sigaction(SIGPIPE, &sa, NULL);
	/* ignored signals are inherited through execv(), but we need this one */
	sa.sa_handler = SIG_DFL;
	sigaction(SIGALRM, &sa, NULL);

	/* the main process has started us with these signals blocked */
	sigemptyset(&sa.sa_mask);
	sigaddset(&sa.sa_mask, SIGTERM);
	sigaddset(&sa.sa_mask, SIGUSR1);
	sigprocmask(SIG_UNBLOCK, &sa.sa_mask, NULL);

	/* initialize gsmtap, if required */
	if (g_bankd->cfg.gsmtap_host) {
		rc = bankd_gsmtap_init(g_bankd->cfg.gsmtap_host);
		if (rc < 0) {
			LOGW(worker, "Unable to open GSMTAP, continuing without it\n");
			g_bankd->cfg.gsmtap_host = NULL;
		}
	}

	worker->client.peer_addr_len = sizeof(worker->client.peer_addr);
	if (getpeername(worker->client.fd, (struct sockaddr *) &worker->client.peer_addr,
			&worker->client.peer_addr_len) < 0) {
		LOGW(worker, "Unable to get client address, invalid client fd? (%s)\n", strerror(errno));
		exit(BW_EXIT_ERROR);
	}
	worker_client_addrstr(buf, sizeof(buf), worker);
	LOGW(worker, "Worker started for client C(%u:%u) at %s, reader '%s'\n",
	     worker->client.clslot.client_id, worker->client.clslot.slot_nr, buf, worker->reader.name);

	/* open the card and respond to the client's connectClientReq */
	rc = g_terminate ? WORKER_RC_TERMINATED : worker_handle_connect(worker);

	/* run the main worker transceive loop body until there was some error */
	while (rc >= 0) {
		if (g_terminate) {
			rc = WORKER_RC_TERMINATED;
			break;
		}
		rc = worker_transceive_loop(worker);
	}

	if (rc == WORKER_RC_TERMINATED)
		LOGW(worker, "Terminated by main process: Cleaning up state\n");
	else if (rc == WORKER_RC_DISCONNECTED)
		LOGW(worker, "Client disconnected: Cleaning up state\n");
	else
		LOGW(worker, "Error %d occurred: Cleaning up state\n", rc);

	/* clean-up */
	card_opened = worker->state == BW_ST_CONN_CLIENT_MAPPED_CARD;
	worker_drv_cleanup(worker);
	close(worker->client.fd);

	if (rc != WORKER_RC_TERMINATED && rc != WORKER_RC_DISCONNECTED)
		exit(BW_EXIT_ERROR);
	exit(card_opened ? BW_EXIT_OK : BW_EXIT_NO_CARD);
}
