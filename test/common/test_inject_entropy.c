// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2026 NXP
 */

#include <stdio.h>

#include "test_common.h"
#include "hsm_api.h"

#ifdef PSA_COMPLIANT

#define INJECT_ENTROPY_RNG_SIZE 32u

static uint8_t entropy[HSM_INJECT_ENTROPY_SIZE] = {
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
	0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
	0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
	0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
	0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
	0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
	0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
};

/* Inject Entropy operation, followed by a random number generation */
static uint8_t test_inject_entropy_subtest_01(hsm_hdl_t sess_hdl)
{
	hsm_err_t err;
	op_inject_entropy_args_t args = {0};
	op_get_random_args_t rng_args = {0};
	uint8_t rng_out[INJECT_ENTROPY_RNG_SIZE] = {0};

	printf("\nInject Entropy: ");

	/* Populate Inject Entropy arguments */
	args.entropy = entropy;
	args.entropy_size = sizeof(entropy);

	err = hsm_inject_entropy(sess_hdl, &args);
	if (err != HSM_NO_ERROR) {
		printf("hsm_inject_entropy err: 0x%x. --> FAILED\n", err);
		return TEST_FAILED;
	}

	printf("hsm_inject_entropy --> SUCCESS\n");

	/* The injected entropy is added to the current DRBG state, the
	 * random number is drawn from the reseeded instance.
	 */
	rng_args.output = rng_out;
	rng_args.random_size = sizeof(rng_out);

	err = hsm_get_random(sess_hdl, &rng_args);
	if (err != HSM_NO_ERROR) {
		printf("hsm_get_random err: 0x%x. --> FAILED\n", err);
		return TEST_FAILED;
	}

	printf("Random Number:\n");
	dump_hex(rng_args.output, rng_args.random_size);

	return TEST_SUCCESS;
}

/* Inject Entropy operation - invalid entropy size */
static uint8_t test_inject_entropy_subtest_02(hsm_hdl_t sess_hdl)
{
	hsm_err_t err;
	op_inject_entropy_args_t args = {0};

	printf("\nInject Entropy (invalid size): ");

	/* Only HSM_INJECT_ENTROPY_SIZE is accepted, any other size
	 * is rejected.
	 */
	args.entropy = entropy;
	args.entropy_size = sizeof(entropy) - 1;

	err = hsm_inject_entropy(sess_hdl, &args);
	if (err == HSM_NO_ERROR) {
		printf("hsm_inject_entropy accepted the size. --> FAILED\n");
		return TEST_FAILED;
	}

	printf("hsm_inject_entropy err: 0x%x. --> SUCCESS\n", err);

	return TEST_SUCCESS;
}

uint8_t test_inject_entropy(hsm_hdl_t sess_hdl)
{
	uint8_t ret = TEST_SUCCESS;

	printf("\n----------------------------------------------------------\n");
	printf("Inject Entropy");
	printf("\n----------------------------------------------------------\n");

	ret |= test_inject_entropy_subtest_01(sess_hdl);

	ret |= test_inject_entropy_subtest_02(sess_hdl);

	printf("\n----------------------------------------------------------\n");

	return ret;
}
#endif
