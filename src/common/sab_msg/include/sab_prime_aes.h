/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2025-2026 NXP
 */

#ifndef SAB_PRIME_AES_H
#define SAB_PRIME_AES_H

/* PRIME commands */
#define PRIME_LOAD_AES_KEY_REQ		0x41
#define PRIME_LOAD_AES_KEY_REQ_SZ	0x2C

/*
 * Wipe a key slot and the token bound to it. One command covers both caches,
 * the request naming which one, and it is the only way to free a slot before
 * the engine is reset: closing the service leaves the keys loaded.
 */
#define PRIME_UNLOAD_KEY_REQ		0x42
#define PRIME_UNLOAD_KEY_REQ_SZ		0x08

/* Key cache a slot belongs to, as named in an unload request. */
#define PRIME_KEY_TYPE_AES		0x00
#define PRIME_KEY_TYPE_HMAC		0x01

/*
 * AES key sizes the engine accepts, in bytes. The load request names the size
 * in a single byte, so a length is checked against these before it is narrowed
 * into the request.
 */
#define PRIME_AES_KEY_SZ_128		16
#define PRIME_AES_KEY_SZ_192		24
#define PRIME_AES_KEY_SZ_256		32

/*
 * Width of the IV field the chaining modes carry, and of the counter field CTR
 * carries in its place. Fixed whatever the length of the IV actually supplied,
 * which is what makes the position of the token word that follows it a
 * constant.
 */
#define PRIME_IV_WORDS			4
#define PRIME_IV_SZ			(PRIME_IV_WORDS * 4)

/*
 * Longest GCM tag the request can name. The length shares a word with the key
 * slot, a byte below it, so a longer one would wrap over the slot number and
 * name a different key.
 */
#define PRIME_GCM_TAG_MAX		16

/*
 * Oneshot request descriptors. Each ends with the token of the key slot it
 * names, so each is one word longer than its fields alone would suggest: the
 * firmware rejects a request whose token does not match the one it minted for
 * that slot, which is what stops a slot being used by anything that did not
 * load it.
 */
#define PRIME_ECB_ENC			0x60
#define PRIME_ECB_DEC			0x61
#define PRIME_ECB_SZ			0x20

#define PRIME_CBC_ENC			0x64
#define PRIME_CBC_DEC			0x65
#define PRIME_CBC_SZ			0x30

#define PRIME_CTR_ENC			0x6C
#define PRIME_CTR_DEC			0x6D
#define PRIME_CTR_SZ			0x30

#define PRIME_GCM_ENC			0x68
#define PRIME_GCM_DEC			0x69
#define PRIME_GCM_SZ			0x38

/**
 * struct prime_key_ref - what the engine returns when a key is loaded
 * @token: token the firmware minted for @keyslot
 * @keyslot: key cache slot the firmware allocated for the key
 *
 * The firmware chooses the slot rather than taking one named by the caller,
 * and binds a random token to it. Both have to be presented together on every
 * later request that uses the key, so they are kept and passed around as one
 * value.
 *
 * Host-only: this is an in/out parameter and never goes on the wire, the
 * response being parsed through struct prime_load_key_rsp instead. It is
 * therefore not packed and must not be copied to a descriptor wholesale; the
 * two fields are placed in the descriptor separately, and are nowhere adjacent
 * in it. @token is first so that the layout carries no padding between them.
 */
struct prime_key_ref {
	uint32_t token;
	uint8_t keyslot;
};

/* PRIME message construction APIs, using mailbox to communicate with FW */
int prime_load_aes_key(void *mu_base, const uint8_t *key, size_t keylen,
		       struct prime_key_ref *ref);
int prime_unload_key(void *mu_base, uint8_t key_slot, uint8_t key_type);

/*
 * Build a oneshot descriptor in the MU slot buffer.
 *
 * Each returns 0, or CRYPTO_OP_MSG_BUILD_FAILED when a length it was given
 * does not fit the field that carries it: a CBC IV or CTR counter that is not
 * exactly PRIME_IV_SZ, a GCM IV longer than PRIME_IV_SZ, or a GCM tag longer
 * than PRIME_GCM_TAG_MAX. Nothing is submitted in that case: the descriptor
 * would be well-formed but describe an operation the caller did not ask for.
 */
uint32_t prime_cbc_construct(uint32_t *mu_buf, uint8_t keyslot, uint32_t token,
			     uint32_t src_addr, uint32_t dst_addr,
			     size_t len, uint8_t enc,
			     uint8_t *iv, size_t ivlen,
			     uint32_t digest_addr, uint8_t sha_algo,
			     uint8_t flag, uint32_t status_addr);
uint32_t prime_ecb_construct(uint32_t *mu_buf, uint8_t keyslot, uint32_t token,
			     uint32_t src_addr, uint32_t dst_addr,
			     size_t len, uint8_t enc,
			     uint32_t digest_addr, uint8_t sha_algo,
			     uint8_t flag, uint32_t status_addr);
uint32_t prime_ctr_construct(uint32_t *mu_buf, uint8_t keyslot, uint32_t token,
			     uint32_t src_addr, uint32_t dst_addr,
			     size_t len, uint8_t enc,
			     uint8_t *ctr, size_t ctrlen,
			     uint32_t digest_addr, uint8_t sha_algo,
			     uint8_t flag, uint32_t status_addr);
uint32_t prime_gcm_construct(uint32_t *mu_buf, uint8_t keyslot, uint32_t token,
			     uint32_t src_addr, uint32_t dst_addr,
			     size_t len, uint8_t enc,
			     uint8_t *iv, size_t ivlen,
			     uint32_t aad_addr, size_t aadlen,
			     uint32_t tag_addr, size_t taglen,
			     uint8_t flag, uint32_t status_addr);

#endif /* SAB_PRIME_AES_H */
