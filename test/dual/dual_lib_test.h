// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2026 NXP
 */

/*
 * Per-API status reporting for the dual-library test. Profile-neutral: only
 * plain types, so it can be included by both the PSA and the non-PSA side.
 */
#ifndef DUAL_LIB_TEST_H
#define DUAL_LIB_TEST_H

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define DUAL_MAX_STEPS	48

/* prefixed with the API reported on, since each function exercises several */
#define dual_print(api, a, ...)	printf("%s(): " a, (api), ##__VA_ARGS__)

enum dual_state {
	DUAL_PASS,
	DUAL_FAIL,
	DUAL_SKIP,
};

#define DUAL_VERDICT(name, ok) \
	printf("%s(): %s\n", (name), (ok) ? "---> PASSED" : "---> FAILED")
#define DUAL_VERDICT_SKIP(name) \
	printf("%s(): ---> SKIPPED\n", (name))

struct dual_step {
	const char *name;
	enum dual_state state;
	unsigned int ret;
};

struct dual_results {
	struct dual_step step[DUAL_MAX_STEPS];
	int count;
};

static inline struct dual_step *dual_record(struct dual_results *r,
					    const char *name,
					    enum dual_state st, unsigned int ret)
{
	struct dual_step *s;

	if (!r || r->count >= DUAL_MAX_STEPS)
		return NULL;

	s = &r->step[r->count++];
	s->name = name;
	s->state = st;
	s->ret = ret;

	return s;
}

static inline int dual_buf_is_zero(const uint8_t *b, int n)
{
	int i;

	for (i = 0; i < n; i++)
		if (b[i])
			return 0;

	return 1;
}

/* hex dump, wrapped so long buffers stay readable */
#define DUAL_HEX_PER_LINE	32

static inline void dual_print_buf(const uint8_t *b, int n)
{
	int i;

	if (n <= 0) {
		printf("\n");
		return;
	}

	for (i = 0; i < n; i++) {
		if (i && (i % DUAL_HEX_PER_LINE) == 0)
			printf("\n    ");

		printf("%02x", b[i]);
	}

	printf("\n");
}

#define DUAL_STEP(r, name, ok, ret) \
	dual_record((r), (name), (ok) ? DUAL_PASS : DUAL_FAIL, (unsigned int)(ret))

#define DUAL_SKIP(r, name) \
	dual_record((r), (name), DUAL_SKIP, 0)

/*
 * lf_str_out returns the lifecycle string each side decoded through the common
 * interface; the caller compares them to confirm the sides reached different
 * libraries.
 */
int dual_hsm_exercise(struct dual_results *res, uint16_t *mono_counter_out,
		      const char **lf_str_out);
int dual_she_exercise(struct dual_results *res, uint16_t mono_counter,
		      const char **lf_str_out);

#endif /* DUAL_LIB_TEST_H */
