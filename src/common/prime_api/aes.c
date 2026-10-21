/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2025-2026 NXP
 */

#include <stdio.h>
#include "sab_prime_process_msg.h"
#include "sab_prime_aes.h"
#include "keyslot.h"
#include "utils.h"

prime_err_t prime_cipher_init(prime_hdl_t service_hdl, aes_key_t *args)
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

	/*
	 * The firmware allocates the slot and mints a token for it, so the
	 * load comes first and the slot is recorded once it is known. An
	 * exhausted cache is reported by the load itself, which can happen
	 * with no slot of this session's own in use: the firmware allocates
	 * the slots, for anything that comes to share the caches.
	 */
	ret = prime_load_aes_key(prime_mu->base,
				 args->key,
				 args->keylen,
				 &ref);
	if (ret)
		return PRIME_ERROR;

	args->keyslot = ref.keyslot;
	args->token = ref.token;

	mark_keyslot(ref.keyslot, AES_KEYSLOT);

	/*
	 * The firmware has just answered, so sweep up any slot an earlier
	 * release could not unload.
	 */
	retry_keyslots();

	hdl->aes_keyslot_map |= BIT(ref.keyslot);

	return PRIME_ERR_NONE;
}
