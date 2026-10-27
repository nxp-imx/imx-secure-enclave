/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2025-2026 NXP
 */

#include <stdio.h>
#include <string.h>

#include "prime.h"
#include "sab_prime_api.h"
#include "sab_prime_aes.h"
#include "mu_regs.h"

/*
 * Copy a byte string into the IV field of a descriptor.
 *
 * The field is a fixed four words wide whatever the IV length, and the token
 * that closes the descriptor sits immediately after it, so a caller passing
 * more than the field holds is refused: copying it would write over the token,
 * or past the end of the MU slot, and truncating it would instead build a
 * well-formed request for an IV that was never asked for, which the firmware
 * would accept and answer with the wrong ciphertext.
 *
 * The FCE takes at most a block of IV, so this is unreachable for a
 * well-formed request; it is here so that the fixed token offsets below are
 * safe to rely on, and so that a malformed one fails where it is built.
 *
 * This bounds the length from above only. GCM names the length of its IV in
 * the descriptor, so a short one is meaningful there; the chaining modes do
 * not, and they check for a whole block before they get here.
 */
static int copy_iv_bytes(volatile uint32_t *mu_reg, uint32_t offset,
			 const uint8_t *src, size_t srclen)
{
	volatile uint8_t *mu_reg_byte = (volatile uint8_t *)&mu_reg[offset];
	uint32_t j;

	if (srclen > PRIME_IV_SZ) {
		printf("IV of %zu bytes exceeds %u\n", srclen, PRIME_IV_SZ);
		return -1;
	}

	if (srclen && !src) {
		printf("IV of %zu bytes with no buffer\n", srclen);
		return -1;
	}

	for (j = 0; j < srclen; j++)
		mu_reg_byte[j] = src[j];

	return 0;
}

uint32_t prime_cbc_construct(uint32_t *mu_buf, uint8_t keyslot, uint32_t token,
			     uint32_t src_addr, uint32_t dst_addr,
			     size_t len, uint8_t enc,
			     uint8_t *iv, size_t ivlen,
			     uint32_t digest_addr, uint8_t sha_algo,
			     uint8_t flag, uint32_t status_addr)
{
	struct prime_msg *hdr = (struct prime_msg *)mu_buf;
	volatile uint32_t *mu_reg = (volatile uint32_t *)mu_buf;
	uint8_t command;
	uint32_t i = 1;

	if (enc)
		command = PRIME_CBC_ENC;
	else
		command = PRIME_CBC_DEC;

	/*
	 * The descriptor has no IV length: the engine reads the whole field as
	 * a block. A shorter IV would leave the rest of the field holding what
	 * the previous request in this MU slot put there, and the engine would
	 * chain from that, so the request has to supply exactly one block.
	 */
	if (ivlen != PRIME_IV_SZ) {
		printf("CBC IV of %zu bytes, expected %u\n", ivlen, PRIME_IV_SZ);
		return CRYPTO_OP_MSG_BUILD_FAILED;
	}

	/* message header - packed into first word */
	PRIME_MSG_HDR_INIT(hdr, command, PRIME_CBC_SZ);

	/* message data */
	mu_reg[i++] = status_addr;
	mu_reg[i++] = (keyslot << PRIME_KEY_SLOT_SHIFT) |
		      (sha_algo << 4) | flag;
	mu_reg[i++] = digest_addr;
	mu_reg[i++] = len;
	mu_reg[i++] = src_addr;
	mu_reg[i++] = dst_addr;

	/* Copy iv bytes */
	if (copy_iv_bytes(mu_reg, i, iv, ivlen))
		return CRYPTO_OP_MSG_BUILD_FAILED;

	/*
	 * The token closes the descriptor, after the IV field. That field is a
	 * fixed PRIME_IV_WORDS wide whatever the IV length, which is what makes
	 * this offset a constant; copy_iv_bytes() holds the IV to it.
	 */
	mu_reg[i + PRIME_IV_WORDS] = token;

	return 0;
}

uint32_t prime_ctr_construct(uint32_t *mu_buf, uint8_t keyslot, uint32_t token,
			     uint32_t src_addr, uint32_t dst_addr,
			     size_t len, uint8_t enc,
			     uint8_t *ctr, size_t ctrlen,
			     uint32_t digest_addr, uint8_t sha_algo,
			     uint8_t flag, uint32_t status_addr)
{
	struct prime_msg *hdr = (struct prime_msg *)mu_buf;
	volatile uint32_t *mu_reg = (volatile uint32_t *)mu_buf;
	uint8_t command;
	uint32_t i = 1;

	if (enc)
		command = PRIME_CTR_ENC;
	else
		command = PRIME_CTR_DEC;

	/*
	 * As for CBC: the counter field has no length in the descriptor and
	 * the engine takes all of it as the initial counter block, so a short
	 * one would count from bytes left by an earlier request.
	 */
	if (ctrlen != PRIME_IV_SZ) {
		printf("CTR counter of %zu bytes, expected %u\n", ctrlen,
		       PRIME_IV_SZ);
		return CRYPTO_OP_MSG_BUILD_FAILED;
	}

	/* message header - packed into first word */
	PRIME_MSG_HDR_INIT(hdr, command, PRIME_CTR_SZ);

	/* message data */
	mu_reg[i++] = status_addr;
	mu_reg[i++] = (keyslot << PRIME_KEY_SLOT_SHIFT) |
		      (sha_algo << 4) | flag;
	mu_reg[i++] = digest_addr;
	mu_reg[i++] = len;
	mu_reg[i++] = src_addr;
	mu_reg[i++] = dst_addr;

	/* Copy counter bytes */
	if (copy_iv_bytes(mu_reg, i, ctr, ctrlen))
		return CRYPTO_OP_MSG_BUILD_FAILED;

	/* The token closes the descriptor, after the counter field */
	mu_reg[i + PRIME_IV_WORDS] = token;

	return 0;
}

uint32_t prime_ecb_construct(uint32_t *mu_buf, uint8_t keyslot, uint32_t token,
			     uint32_t src_addr, uint32_t dst_addr,
			     size_t len, uint8_t enc,
			     uint32_t digest_addr, uint8_t sha_algo,
			     uint8_t flag, uint32_t status_addr)
{
	struct prime_msg *hdr = (struct prime_msg *)mu_buf;
	volatile uint32_t *mu_reg = (volatile uint32_t *)mu_buf;
	uint8_t command;
	uint32_t i = 1;

	if (enc)
		command = PRIME_ECB_ENC;
	else
		command = PRIME_ECB_DEC;

	/* message header - packed into first word */
	PRIME_MSG_HDR_INIT(hdr, command, PRIME_ECB_SZ);

	/* message data */
	mu_reg[i++] = status_addr;
	mu_reg[i++] = (keyslot << PRIME_KEY_SLOT_SHIFT) |
		      (sha_algo << 4) | flag;
	mu_reg[i++] = digest_addr;
	mu_reg[i++] = len;
	mu_reg[i++] = src_addr;
	mu_reg[i++] = dst_addr;

	/* ECB carries no IV, so the token follows the output address */
	mu_reg[i] = token;

	return 0;
}

uint32_t prime_gcm_construct(uint32_t *mu_buf, uint8_t keyslot, uint32_t token,
			     uint32_t src_addr, uint32_t dst_addr,
			     size_t len, uint8_t enc,
			     uint8_t *iv, size_t ivlen,
			     uint32_t aad_addr, size_t aadlen,
			     uint32_t tag_addr, size_t taglen,
			     uint8_t flag, uint32_t status_addr)
{
	struct prime_msg *hdr = (struct prime_msg *)mu_buf;
	volatile uint32_t *mu_reg = (volatile uint32_t *)mu_buf;
	uint8_t command;
	uint32_t i = 1;

	if (enc)
		command = PRIME_GCM_ENC;
	else
		command = PRIME_GCM_DEC;

	/*
	 * The IV and tag lengths share a word with the slot, a byte each, so
	 * they are bounded before they are narrowed into it: a length past a
	 * byte would otherwise wrap over the slot number and name a different
	 * key. The IV is bounded by its field as well, which copy_iv_bytes()
	 * checks.
	 */
	if (taglen > PRIME_GCM_TAG_MAX) {
		printf("GCM tag of %zu bytes exceeds %u\n", taglen,
		       PRIME_GCM_TAG_MAX);
		return CRYPTO_OP_MSG_BUILD_FAILED;
	}

	/* message header - packed into first word */
	PRIME_MSG_HDR_INIT(hdr, command, PRIME_GCM_SZ);

	/* message data */
	mu_reg[i++] = status_addr;
	mu_reg[i++] = (ivlen << 24) |
		      (keyslot << PRIME_KEY_SLOT_SHIFT) |
		      (taglen << 8) | flag;
	mu_reg[i++] = tag_addr;
	mu_reg[i++] = len;
	mu_reg[i++] = src_addr;
	mu_reg[i++] = dst_addr;

	/*
	 * Copy iv bytes. Unlike CBC and CTR, GCM may take an IV shorter than
	 * the four-word field, so the tail of the field keeps what the previous
	 * request in this MU slot left there. That is safe only because word 2
	 * names the IV length and the engine reads that many bytes and no more;
	 * the token offset below is fixed either way.
	 */
	if (copy_iv_bytes(mu_reg, i, iv, ivlen))
		return CRYPTO_OP_MSG_BUILD_FAILED;

	mu_reg[11] = aadlen;
	mu_reg[12] = aad_addr;

	/* The token closes the descriptor, after the associated data */
	mu_reg[13] = token;

	return 0;
}

/*
 * prime_load_aes_key - load a key into the AES cache
 *
 * The firmware allocates the slot and mints a token bound to it, reporting
 * both in the response; @ref is filled in with the pair, which has to be
 * presented together on every later request that uses this key.
 *
 * @keylen is checked against the key sizes the engine takes before it is
 * narrowed into the request: the field is a byte, so a length beyond it would
 * otherwise wrap silently and be refused by the firmware as an invalid size,
 * with nothing to say locally which length was meant.
 */
int prime_load_aes_key(void *mu_base,
		       const uint8_t *key,
		       size_t keylen,
		       struct prime_key_ref *ref)
{
	struct prime_load_key_msg msg = {0};
	struct prime_load_key_rsp rsp = {0};
	int ret;

	if (!ref || !key)
		return -1;

	if (keylen != PRIME_AES_KEY_SZ_128 &&
	    keylen != PRIME_AES_KEY_SZ_192 &&
	    keylen != PRIME_AES_KEY_SZ_256) {
		printf("Unsupported AES key size %zu\n", keylen);
		return -1;
	}

	/* message header */
	PRIME_MSG_HDR_INIT(&msg, PRIME_LOAD_AES_KEY_REQ, PRIME_LOAD_AES_KEY_REQ_SZ);

	/* key info: the slot is not named, the firmware chooses it */
	msg.keysize = (uint8_t)keylen;

	/* key data */
	memcpy(&msg.data[0], key, keylen);

	/* crc */
	msg.data[8] = crc_compute((uint32_t *)&msg, PRIME_LOAD_AES_KEY_REQ_SZ);

	ret = imx_mu_send_recv(mu_base, &msg, &rsp);
	if (ret) {
		/*
		 * The response is only filled in by a completed round-trip, so
		 * on a transport failure there is no status to report: say what
		 * the transport returned instead.
		 */
		printf("Load AES Key transport error %d\n", ret);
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
		printf("Load AES Key returned slot %u outside the cache\n",
		       rsp.keyslot);
		return -1;
	}

	ref->keyslot = (uint8_t)rsp.keyslot;
	ref->token = rsp.token;

	return 0;
}

/*
 * prime_unload_key - wipe a key slot and the token bound to it
 *
 * The only way a slot is freed: a key stays loaded across a close of the
 * service, so a slot that is not unloaded is lost until the engine is reset.
 * One command serves both caches, @key_type naming which one, and it applies
 * however the key arrived. No token is presented, which is what lets this be
 * called for a slot whose token is no longer known.
 */
int prime_unload_key(void *mu_base, uint8_t key_slot, uint8_t key_type)
{
	struct prime_unload_key_msg msg = {0};
	struct prime_msg rsp = {0};
	int ret;

	/* message header */
	PRIME_MSG_HDR_INIT(&msg, PRIME_UNLOAD_KEY_REQ, PRIME_UNLOAD_KEY_REQ_SZ);

	msg.keyslot = key_slot;
	msg.key_type = key_type;

	ret = imx_mu_send_recv(mu_base, &msg, &rsp);
	if (ret)
		printf("Unload Key transport error %d\n", ret);

	return ret;
}
