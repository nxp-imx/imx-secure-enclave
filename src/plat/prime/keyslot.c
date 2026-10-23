/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2026 NXP
 */

#include <stdint.h>
#include <stdio.h>

#include "keyslot.h"
#include "sab_prime_process_msg.h"
#include "sab_prime_aes.h"

/*
 * Unloads still owed to the firmware, per cache.
 *
 * The firmware allocates the slots, so there is no allocator here and no
 * record of what is live either: the slots a session holds are tracked in its
 * own handle, which is what free_keyslot() walks on teardown, and the firmware
 * is free to allocate a slot to anything else that comes to share the caches,
 * so a free count kept here could never be right.
 *
 * What does have to be remembered is a slot whose unload failed. The key is
 * still in it and only an unload takes it out, so the slot would be lost until
 * the engine is reset; keeping it here is what lets retry_keyslots() ask again
 * the next time the firmware is known to be answering.
 */
static uint64_t hmac_pending_unload;
static uint64_t aes_pending_unload;

static uint64_t *pending_unload_map(uint8_t keyslot_type)
{
	if (keyslot_type == HMAC_KEYSLOT)
		return &hmac_pending_unload;

	if (keyslot_type == AES_KEYSLOT)
		return &aes_pending_unload;

	return NULL;
}

/*
 * Record a slot the firmware reported.
 *
 * A slot is only handed out when it is free, so an unload this still owed on
 * it has either already taken effect or been made moot by the firmware itself.
 * Forgetting it here is what stops a retry unloading the key that has just
 * been loaded into the slot.
 */
void mark_keyslot(uint8_t keyslot, uint8_t keyslot_type)
{
	uint64_t *pending;

	if (keyslot >= MAX_PRIME_KEY_SLOT_SUPPORTED)
		return;

	pending = pending_unload_map(keyslot_type);
	if (!pending)
		return;

	*pending &= ~(1ULL << keyslot);
}

void release_keyslot(uint64_t keyslot_mask, uint8_t keyslot_type)
{
	struct uio_prime_mu *prime_mu = get_uio_prime_mu();
	uint64_t *pending;
	uint8_t key_type;
	int keyslot;

	/*
	 * Unloading is what frees a slot: a key stays loaded across a close of
	 * the service, so a slot left behind here is lost until the engine is
	 * reset. Loading zeros over it, which is what this used to do, would
	 * now take a further slot instead of clearing one, the firmware
	 * allocating a fresh slot for every load.
	 */
	pending = pending_unload_map(keyslot_type);
	if (!pending)
		return;

	key_type = (keyslot_type == HMAC_KEYSLOT) ? PRIME_KEY_TYPE_HMAC
						  : PRIME_KEY_TYPE_AES;

	// Iterate through all 64 bits
	for (keyslot = 0; keyslot < MAX_PRIME_KEY_SLOT_SUPPORTED; keyslot++) {
		// Check if bit is set
		if (!(keyslot_mask & (1ULL << keyslot)))
			continue;

		if (prime_unload_key(prime_mu->base, keyslot, key_type)) {
			/*
			 * The key is still in the slot, so the unload is owed:
			 * recording it here is what gives it another attempt,
			 * where dropping it would lose the slot for good.
			 */
			printf("Failed to unload %s keyslot %d\n",
			       keyslot_type == HMAC_KEYSLOT ? "HMAC" : "AES",
			       keyslot);
			*pending |= (1ULL << keyslot);
			continue;
		}

		*pending &= ~(1ULL << keyslot);
	}
}

/*
 * Retry the unloads an earlier release could not get through.
 *
 * Only the slots recorded as owed are swept: a slot that is loaded and in use
 * is none of this function's business, and the key just loaded by the caller
 * is in exactly that state.
 *
 * Called when the firmware has just answered, so an unload that failed before
 * is worth asking for again. One that fails again simply stays recorded.
 */
void retry_keyslots(void)
{
	struct uio_prime_mu *prime_mu = get_uio_prime_mu();
	int keyslot;

	/*
	 * This runs on every key load, and an unload is owed only after one
	 * has failed, so the common case is that there is nothing to retry.
	 */
	if (!hmac_pending_unload && !aes_pending_unload)
		return;

	for (keyslot = 0; keyslot < MAX_PRIME_KEY_SLOT_SUPPORTED; keyslot++) {
		if (hmac_pending_unload & (1ULL << keyslot))
			if (!prime_unload_key(prime_mu->base, keyslot,
					      PRIME_KEY_TYPE_HMAC))
				hmac_pending_unload &= ~(1ULL << keyslot);

		if (aes_pending_unload & (1ULL << keyslot))
			if (!prime_unload_key(prime_mu->base, keyslot,
					      PRIME_KEY_TYPE_AES))
				aes_pending_unload &= ~(1ULL << keyslot);
	}
}
