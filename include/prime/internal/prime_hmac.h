// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2025-2026 NXP
 */

#ifndef PRIME_HMAC_H
#define PRIME_HMAC_H

/**
 * @defgroup prime_hmac PRIME HMAC and Hash Operations
 * @ingroup prime_crypto
 * @brief HMAC generation/verification and SHA hash operations for PRIME security services
 *
 * This module provides message authentication and hashing capabilities including:
 * - HMAC generation and verification
 * - SHA-256, SHA-384, SHA-512 hash operations
 * - Key management for HMAC operations
 * @{
 */

#include "prime_utils.h"

/**
 * @brief Structure describing the HMAC key configuration
 *
 * This structure is used to configure HMAC keys for message authentication
 * operations. Keys can be provided directly or referenced via keyslot.
 */
typedef struct {
	const uint8_t *key;
	//!< Pointer to the HMAC key buffer
	uint32_t keylen;
	//!< Length of the key in bytes
	uint8_t keyslot;
	//!< Key slot identifier for hardware key storage, valid value 0...63.
	//!< Allocated by the firmware and returned here; it cannot be chosen
	//!< by the caller
	uint32_t token;
	//!< Token the firmware minted for this keyslot, returned here together
	//!< with it. Both must be given to every operation using this key
	uint8_t sha_algo;
	//!< SHA algorithm to use with HMAC (from crypto_sha_algorithm enum)
} hmac_key_t;

/**
 * @brief MAC operation types
 *
 * Supported message authentication code operations including HMAC
 * generation, verification, and standalone SHA hash generation.
 */
enum crypto_mac_operation {
	CRYPTO_AUTH_OP_HMAC_GEN,
	//!< HMAC generation operation
	CRYPTO_AUTH_OP_HMAC_VERIFY,
	//!< HMAC verification operation
	CRYPTO_AUTH_OP_SHA_GEN
	//!< SHA hash generation operation (without HMAC)
};

/**
 * @brief SHA hash algorithm types
 *
 * Supported SHA (Secure Hash Algorithm) variants for hashing and HMAC operations.
 */
enum crypto_sha_algorithm {
	CRYPTO_AUTH_SHA_256 = 1,
	//!< SHA-256 algorithm (256-bit digest)
	CRYPTO_AUTH_SHA_384,
	//!< SHA-384 algorithm (384-bit digest)
	CRYPTO_AUTH_SHA_512
	//!< SHA-512 algorithm (512-bit digest)
};

/**
 * @brief MAC operation parameters
 *
 * Structure containing all parameters required for HMAC generation,
 * verification, or SHA hash operations.
 */
struct mac_op_params {
	enum crypto_sha_algorithm sha_algo;
	//!< SHA algorithm to use for the operation
	uint8_t keyslot;
	//!< Key slot identifier (for HMAC operations), from prime_mac_init()
	uint32_t token;
	//!< Token bound to @keyslot (for HMAC operations), from
	//!< prime_mac_init(). Unused by a standalone SHA hash, which is
	//!< unkeyed
	uint8_t dir;
	//!< Operation direction/type (from crypto_mac_operation enum)
	struct buf digest;
	//!< Buffer for digest/MAC output or verification input
};

/**
 * @brief FCE Hash algorithm identifiers
 *
 * These values are placed in bits[5:4] of the FCE flags word (Word 2)
 * of the HASH Generate command (0x80):
 *   1 = SHA256, 2 = SHA384, 3 = SHA512
 */
enum crypto_hash_algorithm {
	CRYPTO_HASH_SHA2_256 = 0x01,
	//!< SHA2-256 (32-byte digest) - FCE flags bits[5:4] = 1
	CRYPTO_HASH_SHA2_384 = 0x02,
	//!< SHA2-384 (48-byte digest) - FCE flags bits[5:4] = 2
	CRYPTO_HASH_SHA2_512 = 0x03,
	//!< SHA2-512 (64-byte digest) - FCE flags bits[5:4] = 3
};

/**
 * @brief Hash one go arguments passed to prime_hash_one_go()
 */
typedef struct {
	enum crypto_hash_algorithm algo;
	//!< Hash algorithm to use
	uint8_t flags;
	//!< Reserved for future use; must be set to 0, currently ignored
	const uint8_t *input;
	//!< Pointer to input data buffer (virtual address)
	uint32_t input_size;
	//!< Length in bytes of the input payload
	uint8_t *output;
	//!< Pointer to output digest buffer (virtual address) must have
	//!< ALIGN_UP(output_size, 64) + sizeof(status_buf_t) bytes allocated
	uint32_t output_size;
	//!< Length in bytes of the output digest
	uint64_t input_phys;
	//!< Physical address of input buffer (DMA accessible, 64-byte aligned)
	uint64_t output_phys;
	//!< Physical address of output buffer (DMA accessible, 64-byte aligned)
} hash_one_go_args_t;

/**
 * @brief Hash one go operation parameters
 *
 * Parameters for a standalone hash operation that does not require
 * a pre-loaded key. The caller provides the algorithm to use
 * and a buffer to receive the output digest.
 */
struct hash_one_go_op_params {
	enum crypto_hash_algorithm algo;
	//!< Hash algorithm to use
	uint8_t flags;
	//!< Reserved for future use; must be set to 0, currently ignored
	struct buf digest;
	//!< Output digest buffer (virt + phys addresses, len = digest size)
};

/**
 * @brief Initialize HMAC with the specified key
 *
 * This function initializes the HMAC engine with the provided key
 * configuration. The key can be loaded into a hardware keyslot for
 * subsequent HMAC operations.
 *
 * @param[in] service_hdl Handle to the PRIME service session
 * @param[in] args Pointer to HMAC key configuration structure
 *
 * @return PRIME_ERR_NONE on success
 * @return PRIME_ERR_INVALID_PARAM if parameters are invalid
 * @return PRIME_ERR_SERVICE_OPEN if service is not properly opened
 * @return PRIME_ERROR on other errors
 */
prime_err_t prime_mac_init(prime_hdl_t service_hdl, hmac_key_t *args);

/**
 * @brief Perform a hash one go operation
 *
 * Computes a hash digest over the input buffer in a single FCE operation.
 *
 * The operation completes before the call returns. Its status buffer is
 * the one the caller allocates behind the digest, at
 * args->output + ALIGN_UP(args->output_size, 64), and after the call it
 * holds the status_code and error_info the FCE reported, as it does for
 * an operation submitted through prime_process_ops().
 *
 * @param[in] service_hdl Handle to the PRIME service session
 * @param[in] args        Pointer to hash one go arguments
 *
 * @return PRIME_ERR_NONE on success
 * @return PRIME_ERR_INVALID_PARAM if parameters are invalid or NULL, or the
 *         operation could not be built from them
 * @return PRIME_ERR_BUSY if the engine FIFO was full; nothing was submitted
 * @return PRIME_ERR_FW_STATUS if the FCE reported an error; read
 *         status_code and error_info from the status buffer
 * @return PRIME_ERROR on other errors
 */
prime_err_t prime_hash_one_go(prime_hdl_t service_hdl,
			      hash_one_go_args_t *args);

/** @} */ /* end of prime_hmac group */

#endif
