/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2025-2026 NXP
 */

#include <stdio.h>
#include "sab_prime_process_msg.h"
#include "sab_prime_mac.h"
#include "keyslot.h"
#include "utils.h"

prime_err_t prime_mac_init(prime_hdl_t service_hdl, hmac_key_t *args)
{
	struct uio_prime_mu *prime_mu = get_uio_prime_mu();
	struct prime_key_ref ref = {0};
	prime_service_t *hdl;
	int ret;

	hdl = prime_session_to_ptr(service_hdl);
	if (!hdl) {
		printf("Invalid handle\n");
		return PRIME_ERROR;
	}

	/* As for the AES cache: the firmware chooses the slot. */
	ret = prime_load_hmac_key(prime_mu->base,
				  args->key,
				  args->keylen,
				  args->sha_algo,
				  &ref);
	if (ret)
		return PRIME_ERROR;

	args->keyslot = ref.keyslot;
	args->token = ref.token;

	mark_keyslot(ref.keyslot, HMAC_KEYSLOT);

	/*
	 * The firmware has just answered, so sweep up any slot an earlier
	 * release could not unload.
	 */
	retry_keyslots();

	hdl->hmac_keyslot_map |= BIT(ref.keyslot);

	return PRIME_ERR_NONE;
}
