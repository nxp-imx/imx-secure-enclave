// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2026 NXP
 */

/*
 * Dual-library functional test: loads libele_hsm.so and lib_she.so in one
 * process and runs each library's API set as independent reference testcases.
 *
 * The two sides are separate translation units because the PSA and non-PSA
 * headers define different layouts for the same type names; this file includes
 * no Secure Enclave header.
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "dual_lib_test.h"

static const char *state_str(enum dual_state s)
{
	switch (s) {
	case DUAL_FAIL:
		return "FAILED";
	default:
		return "SKIPPED";
	}
}

int main(void)
{
	const char *hsm_lf_str = NULL, *she_lf_str = NULL;
	struct dual_results res = { 0 };
	uint16_t mono_counter = 0;
	int pub_len, mac_len, i;
	int pass = 0, fail = 0, skip = 0;
	int isolated;

	printf("\n------ DUAL LIBRARY TEST STARTING ------\n");
	printf("libele_hsm.so and lib_she.so loaded in one process\n");

	printf("\n------ ELE HSM TESTS ------\n");
	pub_len = dual_hsm_exercise(&res, &mono_counter, &hsm_lf_str);

	printf("\n------ SHE TESTS ------\n");
	mac_len = dual_she_exercise(&res, mono_counter, &she_lf_str);

	printf("\n------ LIBRARY ISOLATION ------\n");
	if (!hsm_lf_str || !she_lf_str) {
		/* a side did not get far enough to decode the lifecycle */
		DUAL_SKIP(&res, "library isolation");
		DUAL_VERDICT_SKIP("library isolation");
	} else {
		/*
		 * The two libraries define get_soc_lf_str() differently, because
		 * the lifecycle constants differ between the profiles. The same
		 * lifecycle must therefore decode to a different string; an equal
		 * result means both sides reached the same library.
		 */
		isolated = strcmp(hsm_lf_str, she_lf_str) != 0;
		printf("get_soc_lf_str(): hsm_ : %s  she_ : %s\n",
		       hsm_lf_str, she_lf_str);
		DUAL_STEP(&res, "library isolation", isolated, 0);
		DUAL_VERDICT("library isolation", isolated);
	}

	for (i = 0; i < res.count; i++) {
		switch (res.step[i].state) {
		case DUAL_PASS:
			pass++;
			break;
		case DUAL_FAIL:
			fail++;
			break;
		default:
			skip++;
			break;
		}
	}

	printf("\n------ DUAL LIBRARY TEST SUMMARY ------\n");
	printf("HSM public key : %d bytes  SHE mac : %d bytes\n",
	       pub_len > 0 ? pub_len : 0, mac_len > 0 ? mac_len : 0);
	printf("%d APIs : %d passed, %d failed, %d skipped\n",
	       res.count, pass, fail, skip);

	for (i = 0; i < res.count; i++)
		if (res.step[i].state != DUAL_PASS)
			printf("%s(): %s ret : 0x%x\n", res.step[i].name,
			       state_str(res.step[i].state), res.step[i].ret);

	printf("DUAL LIBRARY TEST ---> %s\n", fail ? "FAILED" : "PASSED");

	return fail ? 1 : 0;
}
