// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2026 NXP
 */

#ifndef HSM_INJECT_ENTROPY_H
#define HSM_INJECT_ENTROPY_H

#include "hsm_utils.h"
#include "hsm_common_def.h"

#ifdef PSA_COMPLIANT
/**
 * @defgroup group43 Inject Entropy
 * @{
 */

/**
 * Entropy buffer size in bytes, the only size accepted.
 */
#define HSM_INJECT_ENTROPY_SIZE 64u

/**
 * Structure representing the Inject Entropy operation member arguments
 */
typedef struct {
	uint8_t *entropy;
	//!< Pointer to the entropy buffer to inject.
	uint32_t entropy_size;
	//!< Entropy buffer size in bytes.
	//!< Only \ref HSM_INJECT_ENTROPY_SIZE is accepted.
	uint16_t flags;
	//!< Reserved, must be 0.
} op_inject_entropy_args_t;

/**
 * This command is used to inject caller supplied entropy into the DRBG.
 *
 * The provided entropy is added to the current DRBG state, so that the
 * subsequent random number generation (\ref hsm_get_random) draws from the
 * reseeded instance.
 *
 * \param session_hdl handle identifying the current session. SE lib service
 * handle can be used instead.
 * \param args pointer to the structure containing the function arguments.
 *
 * \return error code
 */
hsm_err_t hsm_inject_entropy(hsm_hdl_t session_hdl,
			     op_inject_entropy_args_t *args);
/** @} end of Inject Entropy flow */
#endif
#endif
