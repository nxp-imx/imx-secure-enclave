/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2025-2026 NXP
 */

#include <stdio.h>

#include "prime.h"
#include "sab_prime_process_msg.h"
#include "sab_prime_mac.h"
#include "sab_prime_aes.h"
#include "sab_prime_api.h"
#include "mu_regs.h"
#include "internal/cache.h"

static int32_t get_inbound_addr(prime_service_t *hdl, uint64_t phys_addr,
				uint32_t len, uint32_t *inbound_addr)
{
	/* If 32-bit address, use it directly */
	if ((phys_addr >> 32) == 0) {
		*inbound_addr = (uint32_t)phys_addr;
		return 0;
	}

	if (phys_addr < hdl->physical_addr ||
	    (phys_addr + len) > (hdl->physical_addr + hdl->size)) {
		printf("Physical address is not owned by requestor\n");
		return -1;
	}

	*inbound_addr = (hdl->inbound_addr + (phys_addr - hdl->physical_addr));
	return 0;
}

uint32_t prime_mac_build(prime_service_t *hdl,
			 crypto_op_args_t *op,
			 uint8_t buf_off,
			 uint8_t flag)
{
	struct uio_prime_mu *prime_mu = get_uio_prime_mu();
	uint32_t *mu_buf = (uint32_t *)(prime_mu->mu_buf + buf_off);
	uint32_t inbound_src_addr, inbound_digest_addr, inbound_status_addr;

	if (get_inbound_addr(hdl, op->src.phys_addr, op->src.len, &inbound_src_addr) < 0)
		return CRYPTO_OP_MSG_BUILD_FAILED;

	if (get_inbound_addr(hdl, op->op_mac_args.digest.phys_addr,
			     op->op_mac_args.digest.len, &inbound_digest_addr) < 0)
		return CRYPTO_OP_MSG_BUILD_FAILED;

	if (get_inbound_addr(hdl, (uint64_t)op->crypto_status.phys_addr,
			     1, &inbound_status_addr) < 0)
		return CRYPTO_OP_MSG_BUILD_FAILED;

	/* Update status code as success, FW will update this on error */
	op->crypto_status.virt_addr->status_code = REQ_SUCCESS;
	op->crypto_status.virt_addr->error_info = 0x00;

	data_cache_clean((uint8_t *)op->crypto_status.virt_addr,
			 sizeof(status_buf_t), CACHE_CLEAN_INVALIDATE);

	return prime_mac_construct(mu_buf, op->op_mac_args.keyslot,
				   op->op_mac_args.token,
				   inbound_src_addr, op->src.len,
				   inbound_digest_addr,
				   op->op_mac_args.sha_algo,
				   op->op_mac_args.dir, flag,
				   inbound_status_addr);
}

uint32_t prime_cipher_build(prime_service_t *hdl,
			    crypto_op_args_t *op,
			    uint8_t buf_off,
			    uint8_t flag)
{
	struct uio_prime_mu *prime_mu = get_uio_prime_mu();
	uint32_t *mu_buf = (uint32_t *)(prime_mu->mu_buf + buf_off);
	uint32_t digest_addr = 0;
	uint8_t sha_algo = 0;
	uint32_t inbound_src_addr, inbound_dst_addr, inbound_status_addr;

	if (get_inbound_addr(hdl, op->src.phys_addr, op->src.len, &inbound_src_addr) < 0)
		return CRYPTO_OP_MSG_BUILD_FAILED;

	if (get_inbound_addr(hdl, op->dst.phys_addr, op->dst.len, &inbound_dst_addr) < 0)
		return CRYPTO_OP_MSG_BUILD_FAILED;

	if (get_inbound_addr(hdl, (uint64_t)op->crypto_status.phys_addr,
			     1, &inbound_status_addr))
		return CRYPTO_OP_MSG_BUILD_FAILED;

	/* Update status code as success, FW will update this on error */
	op->crypto_status.virt_addr->status_code = REQ_SUCCESS;
	op->crypto_status.virt_addr->error_info = 0x00;

	data_cache_clean((uint8_t *)op->crypto_status.virt_addr,
			 sizeof(status_buf_t), CACHE_CLEAN_INVALIDATE);

	switch (op->op_aes_args.algo) {
	case CRYPTO_CIPHER_AES_CBC:
		return prime_cbc_construct(mu_buf, op->op_aes_args.keyslot,
					   op->op_aes_args.token,
					   inbound_src_addr, inbound_dst_addr,
					   op->src.len, op->op_aes_args.enc,
					   op->op_aes_args.iv,
					   op->op_aes_args.ivlen,
					   digest_addr, sha_algo, flag,
					   inbound_status_addr);
	case CRYPTO_CIPHER_AES_ECB:
		return prime_ecb_construct(mu_buf, op->op_aes_args.keyslot,
					   op->op_aes_args.token,
					   inbound_src_addr, inbound_dst_addr,
					   op->src.len, op->op_aes_args.enc,
					   digest_addr, sha_algo, flag,
					   inbound_status_addr);
	case CRYPTO_CIPHER_AES_CTR:
		return prime_ctr_construct(mu_buf, op->op_aes_args.keyslot,
					   op->op_aes_args.token,
					   inbound_src_addr, inbound_dst_addr,
					   op->src.len, op->op_aes_args.enc,
					   op->op_aes_args.iv,
					   op->op_aes_args.ivlen,
					   digest_addr, sha_algo, flag,
					   inbound_status_addr);
	default:
		printf("unsupported cipher algo %u", op->op_aes_args.algo);
		return CRYPTO_OP_INVALID_ALGO;
	}
}

uint32_t prime_aead_build(prime_service_t *hdl,
			  crypto_op_args_t *op,
			  uint8_t buf_off,
			  uint8_t flag)
{
	struct uio_prime_mu *prime_mu = get_uio_prime_mu();
	uint32_t *mu_buf = (uint32_t *)(prime_mu->mu_buf + buf_off);
	uint32_t inbound_src_addr, inbound_dst_addr;
	uint32_t inbound_aad_addr, inbound_tag_addr;
	uint32_t inbound_status_addr;

	if (get_inbound_addr(hdl, op->src.phys_addr, op->src.len, &inbound_src_addr) < 0)
		return CRYPTO_OP_MSG_BUILD_FAILED;

	if (get_inbound_addr(hdl, op->dst.phys_addr, op->dst.len, &inbound_dst_addr) < 0)
		return CRYPTO_OP_MSG_BUILD_FAILED;

	if (get_inbound_addr(hdl, op->op_aead_args.aad.phys_addr,
			     op->op_aead_args.aad.len, &inbound_aad_addr) < 0)
		return CRYPTO_OP_MSG_BUILD_FAILED;

	if (get_inbound_addr(hdl, op->op_aead_args.tag.phys_addr,
			     op->op_aead_args.tag.len, &inbound_tag_addr) < 0)
		return CRYPTO_OP_MSG_BUILD_FAILED;

	if (get_inbound_addr(hdl, (uint64_t)op->crypto_status.phys_addr,
			     1, &inbound_status_addr) < 0)
		return CRYPTO_OP_MSG_BUILD_FAILED;

	/* Update status code as success, FW will update this on error */
	op->crypto_status.virt_addr->status_code = REQ_SUCCESS;
	op->crypto_status.virt_addr->error_info = 0x00;

	data_cache_clean((uint8_t *)op->crypto_status.virt_addr,
			 sizeof(status_buf_t), CACHE_CLEAN_INVALIDATE);

	switch (op->op_aead_args.algo) {
	case CRYPTO_AEAD_AES_GCM:
		return prime_gcm_construct(mu_buf, op->op_aead_args.keyslot,
					   op->op_aead_args.token,
					   inbound_src_addr, inbound_dst_addr,
					   op->src.len, op->op_aead_args.enc,
					   op->op_aead_args.iv,
					   op->op_aead_args.ivlen,
					   inbound_aad_addr,
					   op->op_aead_args.aad.len,
					   inbound_tag_addr,
					   op->op_aead_args.tag.len,
					   flag, inbound_status_addr);
	default:
		printf("unsupported aead algo %u", op->op_aead_args.algo);
		return CRYPTO_OP_INVALID_ALGO;
	}
}

/*
 * prime_hash_build - build FCE HASH Generate MU slot buffer
 *
 * FCE HASH Generate message layout:
 *   W0: Header  (cmd=0x80, size=0x18)
 *   W1: Status Address
 *   W2: Flags   (bits[5:4]=hash_algo, bit1=AutoPOP, bit0=Signal)
 *   W3: Digest Address
 *   W4: Payload Byte Length
 *   W5: Input Address
 *
 * Hash algo in flags bits[5:4]:
 *   CRYPTO_HASH_SHA2_256 (0x01) -> FCE_HASH_ALGO_SHA256 (1<<4)
 *   CRYPTO_HASH_SHA2_384 (0x02) -> FCE_HASH_ALGO_SHA384 (2<<4)
 *   CRYPTO_HASH_SHA2_512 (0x03) -> FCE_HASH_ALGO_SHA512 (3<<4)
 */
int prime_hash_build(prime_service_t *hdl, crypto_op_args_t *op,
		     uint8_t buf_off, uint8_t flag)
{
	struct uio_prime_mu *prime_mu = get_uio_prime_mu();
	uint32_t *mu_buf = (uint32_t *)(prime_mu->mu_buf + buf_off);
	uint32_t inbound_src_addr, inbound_digest_addr, inbound_status_addr;
	uint8_t algo = (uint8_t)op->op_hash_args.algo;
	uint32_t fce_flags;

	if (algo < CRYPTO_HASH_SHA2_256 || algo > CRYPTO_HASH_SHA2_512) {
		printf("%s: invalid algo %u\n", __func__, algo);
		return CRYPTO_OP_INVALID_ALGO;
	}

	if (get_inbound_addr(hdl, op->src.phys_addr, op->src.len,
			     &inbound_src_addr) < 0)
		return CRYPTO_OP_MSG_BUILD_FAILED;

	if (get_inbound_addr(hdl, op->op_hash_args.digest.phys_addr,
			     op->op_hash_args.digest.len,
			     &inbound_digest_addr) < 0)
		return CRYPTO_OP_MSG_BUILD_FAILED;

	if (get_inbound_addr(hdl, (uint64_t)op->crypto_status.phys_addr,
			     1, &inbound_status_addr) < 0)
		return CRYPTO_OP_MSG_BUILD_FAILED;

	/* Update status code as success, FW will update this on error */
	op->crypto_status.virt_addr->status_code = REQ_SUCCESS;
	op->crypto_status.virt_addr->error_info = 0x00;

	data_cache_clean((uint8_t *)op->crypto_status.virt_addr,
			 sizeof(status_buf_t), CACHE_CLEAN_INVALIDATE);

	/*
	 * Build FCE flags word (W2):
	 * - bits[5:4]: hash algorithm (algo value maps directly:
	 *              1=SHA256, 2=SHA384, 3=SHA512)
	 * - bit1: AutoPOP (from push flag bit1)
	 * - bit0: Signal (from push flag bit0)
	 */
	fce_flags = ((uint32_t)algo << 4) | (flag & 0x3);

	prime_hash_construct(mu_buf,
			     inbound_status_addr,
			     fce_flags,
			     inbound_digest_addr,
			     op->src.len,
			     inbound_src_addr);
	return 0;
}
