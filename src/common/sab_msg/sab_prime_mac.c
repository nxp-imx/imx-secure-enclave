/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2025-2026 NXP
 */

#include <stdio.h>
#include <string.h>

#include "prime.h"
#include "sab_prime_api.h"
#include "sab_prime_mac.h"
#include "mu_regs.h"

uint32_t prime_mac_construct(uint32_t *mu_buf, uint8_t keyslot, uint32_t token,
			     uint32_t src_addr, size_t len,
			     uint32_t digest_addr, uint8_t sha_algo,
			     uint8_t dir, uint8_t flag,
			     uint32_t status_addr)
{
	struct prime_msg *hdr = (struct prime_msg *)mu_buf;
	volatile uint32_t *mu_reg = (volatile uint32_t *)mu_buf;
	uint8_t command;
	uint32_t i = 1;

	switch (dir) {
	case CRYPTO_AUTH_OP_HMAC_GEN:
		command = PRIME_HMAC_GEN;
		break;
	case CRYPTO_AUTH_OP_HMAC_VERIFY:
		command = PRIME_HMAC_VERIFY;
		break;
	case CRYPTO_AUTH_OP_SHA_GEN:
		/*
		 * The unkeyed hash is a shorter descriptor than the keyed
		 * ones: it names no slot, so it carries no token either.
		 */
		prime_hash_construct(mu_buf, status_addr,
				     (sha_algo << 4) | flag,
				     digest_addr, len, src_addr);
		return 0;
	default:
		/*
		 * Rejected rather than treated as one of the three. A
		 * direction outside the enum says the caller built the
		 * operation wrong, and guessing at it would submit a
		 * descriptor they did not ask for.
		 */
		printf("unsupported mac operation %u\n", dir);
		return CRYPTO_OP_INVALID_ALGO;
	}

	/* message header - packed into first word */
	PRIME_MSG_HDR_INIT(hdr, command, PRIME_AUTH_SZ);

	/* message data */
	mu_reg[i++] = status_addr;
	mu_reg[i++] = (keyslot << PRIME_KEY_SLOT_SHIFT) |
		      (sha_algo << 4) | flag;
	mu_reg[i++] = digest_addr;
	mu_reg[i++] = len;
	mu_reg[i++] = src_addr;

	/* The token closes the descriptor, after the input address */
	mu_reg[i] = token;

	return 0;
}

/*
 * prime_hash_construct - build FCE HASH Generate MU slot buffer
 *
 * FCE HASH Generate message layout:
 *   W0: Header  (cmd=0x80, size=0x18)
 *   W1: Status Address
 *   W2: Flags   (bits[5:4]=hash_algo, bit1=AutoPOP, bit0=Signal)
 *   W3: Digest Address
 *   W4: Payload Byte Length
 *   W5: Input Address
 *
 * Hash algorithm encoding in flags bits[5:4]:
 *   FCE_HASH_ALGO_SHA256 (1<<4) = SHA256
 *   FCE_HASH_ALGO_SHA384 (2<<4) = SHA384
 *   FCE_HASH_ALGO_SHA512 (3<<4) = SHA512
 */
void prime_hash_construct(uint32_t *mu_buf,
			  uint32_t status_addr,
			  uint32_t flags,
			  uint32_t digest_addr,
			  uint32_t input_len,
			  uint32_t src_addr)
{
	struct prime_msg *hdr = (struct prime_msg *)mu_buf;
	volatile uint32_t *mu_reg = (volatile uint32_t *)mu_buf;
	uint32_t i = 1;

	/* message header - packed into first word */
	PRIME_MSG_HDR_INIT(hdr, PRIME_HASH, PRIME_HASH_SZ);

	/* message data */
	mu_reg[i++] = status_addr;
	mu_reg[i++] = flags;
	mu_reg[i++] = digest_addr;
	mu_reg[i++] = input_len;
	mu_reg[i] = src_addr;
}

/*
 * prime_load_hmac_key - load a key into the HMAC cache
 *
 * As for the AES cache, the firmware allocates the slot and mints a token
 * bound to it, reporting both in the response.
 *
 * The SHA algorithm occupies the low byte of the word after the header, where
 * the slot used to sit; sending it one byte up is accepted on the wire and
 * refused.
 *
 * @keylen is bounded by the key area of the request, an HMAC key being as long
 * as the block size of its hash; a longer one would otherwise be copied past
 * the area and over the checksum that follows it.
 */
int prime_load_hmac_key(void *mu_base,
			const uint8_t *key,
			size_t keylen,
			uint8_t sha_algo,
			struct prime_key_ref *ref)
{
	struct prime_msg msg = {0};
	struct prime_load_key_rsp rsp = {0};
	int ret;

	if (!ref || !key)
		return -1;

	if (keylen > PRIME_HMAC_KEY_MAX) {
		printf("HMAC key of %zu bytes exceeds %u\n", keylen,
		       PRIME_HMAC_KEY_MAX);
		return -1;
	}

	/* message header */
	PRIME_MSG_HDR_INIT(&msg, PRIME_LOAD_HMAC_KEY_REQ, PRIME_LOAD_HMAC_KEY_REQ_SZ);

	/* message data: the slot is not named, the firmware chooses it */
	msg.data[0] = sha_algo;
	memcpy(&msg.data[1], key, keylen);
	msg.data[33] = crc_compute((uint32_t *)&msg, PRIME_LOAD_HMAC_KEY_REQ_SZ);

	ret = imx_mu_send_recv(mu_base, &msg, &rsp);
	if (ret) {
		/* No status to report on a transport failure, as for AES. */
		printf("Load HMAC Key transport error %d\n", ret);
		return ret;
	}

	/*
	 * The slot is a full word in the response and a byte everywhere it is
	 * used, and it is used as a bit index into 64-bit maps: a value past
	 * the cache would be truncated to a different slot, or shift past the
	 * width of the map. The firmware allocates within the cache, so this is
	 * a check on the response rather than an expected path.
	 */
	if (rsp.keyslot >= MAX_PRIME_KEY_SLOT_SUPPORTED) {
		printf("Load HMAC Key returned slot %u outside the cache\n",
		       rsp.keyslot);
		return -1;
	}

	ref->keyslot = (uint8_t)rsp.keyslot;
	ref->token = rsp.token;

	return 0;
}
