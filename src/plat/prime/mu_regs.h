/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2025-2026 NXP
 */

#ifndef MU_REGS_H
#define MU_REGS_H

#include <stdint.h>

#define REQ_SUCCESS	0xd6
#define PRIME_FIFO_FULL	0x2029
#define PRIME_MAX_MSG	40U

struct mu_type {
	uint32_t ver;
	uint32_t par;
	uint32_t cr;
	uint32_t sr;
	uint32_t reserved0[60];
	uint32_t fcr;
	uint32_t fsr;
	uint32_t reserved1[2];
	uint32_t gier;
	uint32_t gcr;
	uint32_t gsr;
	uint32_t reserved2;
	uint32_t tcr;
	uint32_t tsr;
	uint32_t rcr;
	uint32_t rsr;
	uint32_t reserved3[52];
	uint32_t tr[16];
	uint32_t reserved4[16];
	uint32_t rr[16];
	uint32_t reserved5[14];
	uint32_t mu_attr;
};

struct prime_msg {
	volatile uint8_t version;
	volatile uint8_t size;
	volatile uint8_t command;
	volatile uint8_t tag;
	uint32_t data[(PRIME_MAX_MSG - 1U)];
};

/*
 * Load-key request of the AES cache.
 *
 * The destination slot is not named: the firmware allocates the first free
 * slot of the cache and reports it back, so the byte that used to carry it is
 * reserved. The key size occupies the low byte of the word after the header,
 * where the slot used to sit; sending it one byte up is accepted on the wire
 * and refused as an invalid key size.
 */
struct prime_load_key_msg {
	volatile uint8_t version;
	volatile uint8_t size;
	volatile uint8_t command;
	volatile uint8_t tag;
	volatile uint8_t keysize;
	volatile uint8_t reserved;
	uint8_t rfu[2];
	uint32_t data[(PRIME_MAX_MSG - 2U)];
};

/*
 * Unload request. Names the slot and which of the two caches it belongs to,
 * and carries no token: the slot number alone is enough to wipe it.
 */
struct prime_unload_key_msg {
	volatile uint8_t version;
	volatile uint8_t size;
	volatile uint8_t command;
	volatile uint8_t tag;
	volatile uint8_t keyslot;
	volatile uint8_t key_type;
	uint8_t rfu[2];
};

/*
 * Response to either load-key request: the status, then the slot the firmware
 * allocated and the token it minted for it. Both have to be presented together
 * on every later request that uses the key.
 */
struct prime_load_key_rsp {
	volatile uint8_t version;
	volatile uint8_t size;
	volatile uint8_t command;
	volatile uint8_t tag;
	uint32_t status;
	uint32_t keyslot;
	uint32_t token;
};

int imx_mu_send_recv(void *base, void *tx_msg, void *rx_msg);
void imx_mu_init(struct mu_type *base);

#endif /* MU_REGS_H */
