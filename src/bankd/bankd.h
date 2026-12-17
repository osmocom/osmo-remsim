#pragma once

#include <stdbool.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#include <wintypes.h>
#include <winscard.h>

#include <osmocom/core/linuxlist.h>
#include <osmocom/core/select.h>
#include <osmocom/core/timer.h>

#include "rspro_util.h"
#include "slotmap.h"
#include "rspro_client_fsm.h"
#include "debug.h"

extern struct value_string worker_state_names[];

#define LOGW(w, fmt, args...) \
	LOGP(DBANKDW, LOGL_INFO, "[%03u B%u:%u %s] " fmt, (w)->num, (w)->slot.bank_id, (w)->slot.slot_nr, get_value_string(worker_state_names, (w)->state), \
		## args)

/* file descriptor number of the client connection in a worker process */
#define BANKD_WORKER_CLIENT_FD	3

/* exit status of a worker process, evaluated by the main process */
enum bankd_worker_exit_status {
	/* orderly termination, the card was opened */
	BW_EXIT_OK		= 0,
	/* some error occurred */
	BW_EXIT_ERROR		= 1,
	/* invalid command line arguments */
	BW_EXIT_USAGE		= 2,
	/* orderly termination, but the card could not be opened */
	BW_EXIT_NO_CARD		= 3,
};

struct bankd;
struct bankd_slot_state;

enum bankd_worker_state {
	/* TCP established, client has identified itself, mapping exists */
	BW_ST_CONN_CLIENT_MAPPED,
	/* TCP established, client identified, mapping exists, card opened */
	BW_ST_CONN_CLIENT_MAPPED_CARD,
};


/* bankd worker instance; one per worker process (client connection / card slot) */
struct bankd_worker {
	/* back-pointer to bankd */
	struct bankd *bankd;

	/* name of the worker */
	char *name;

	/* worker number (used for logging) */
	unsigned int num;
	/* worker state */
	enum bankd_worker_state state;
	/* timeout to use for blocking read */
	unsigned int timeout;

	/* slot number we are representing */
	struct bank_slot slot;

	/* top talloc context for this worker */
	void *tall_ctx;

	const struct bankd_driver_ops *ops;

	/* File descriptor of the TCP connection to the remsim-client (modem) */
	struct {
		int fd;
		struct sockaddr_storage peer_addr;
		socklen_t peer_addr_len;
		struct client_slot clslot;
	} client;

	struct {
		const char *name;
		union {
			struct {
				/* PC/SC context / application handle */
				SCARDCONTEXT hContext;
				/* PC/SC card handle */
				SCARDHANDLE hCard;
			} pcsc;
		};
	} reader;

	struct {
		uint8_t atr[MAX_ATR_SIZE];
		unsigned int atr_len;
	} card;

	/* last known state of the SIM card VCC indication */
	bool last_vccPresent;

	/* last known state of the SIM card reset indication */
	bool last_resetActive;
};

/* bankd card reader driver operations */
struct bankd_driver_ops {
	/* open a given card/slot: called once client + mapping exists */
	int (*open_card)(struct bankd_worker *worker);
	/* reset a given card/slot with either cold or warm reset */
	int (*reset_card)(struct bankd_worker *worker, bool cold_reset);
	int (*transceive)(struct bankd_worker *worker, const uint8_t *out, size_t out_len,
			  uint8_t *in, size_t *in_len);
	/* called at cleanup time of a worker: clear any driver related state */
	void (*cleanup)(struct bankd_worker *worker);
};

/* global bank daemon.  In the main process, all members are used.  In a worker
 * process, only comp_id and cfg are used (and pcsc_slot_names is empty). */
struct bankd {
	struct app_comp_id comp_id;
	/* RSPRO connection to the remsim-server */
	struct rspro_server_conn srvc;

	/* TCP socket at which we are listening for client connections */
	struct osmo_fd accept_ofd;
	/* re-enables accept_ofd after accept() has failed */
	struct osmo_timer_list accept_timer;

	/* list of slot mappings */
	struct slotmaps *slotmaps;

	/* list of client connections (struct bankd_client) */
	struct llist_head clients;

	/* state of each bank slot (array of srvc.bankd.num_slots elements) */
	struct bankd_slot_state *slots;

	struct llist_head pcsc_slot_names;

	struct {
		bool permit_shared_pcsc;
		/* maximum duration (seconds) of a PC/SC operation, 0 to disable */
		int pcsc_timeout;
		char *gsmtap_host;
		int gsmtap_slot;
		/* logging related options, to be passed on to worker processes */
		const char *log_mask;
		int log_level;
		bool log_timestamp;
		bool log_disable_color;
	} cfg;
};

extern struct bankd *g_bankd;

/* bankd_worker.c */
int bankd_worker_main(int argc, char **argv);

int bankd_pcsc_read_slotnames(struct bankd *bankd, const char *csv_file);
const char *bankd_pcsc_get_slot_name(struct bankd *bankd, const struct bank_slot *slot);

extern const struct bankd_driver_ops pcsc_driver_ops;
