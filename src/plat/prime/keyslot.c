/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2026 NXP
 */

#include <stdint.h>
#include <stdio.h>

#include "keyslot.h"
#include "sab_prime_process_msg.h"
#include "sab_prime_aes.h"

/*
 * Slots the library has seen handed out, per cache. The firmware allocates
 * them, so this is a record of what has been loaded rather than an allocator:
 * the firmware is free to allocate a slot to anything else that comes to
 * share the caches, so a free count kept here could never be right.
 *
 * What it is still good for is releasing a slot that a session did not unload
 * itself, which is what free_keyslot() walks.
 *
 * A slot whose unload failed stays set, because the key is still in it and
 * only an unload takes it out; retry_keyslots() sweeps those up the next time
 * the firmware is known to be answering.
 */
static uint64_t hmac_keyslot_map;  // 0 = free, 1 = occupied
static uint64_t aes_keyslot_map;  // 0 = free, 1 = occupied

/* Record a slot the firmware reported, so a later release can find it. */
void mark_keyslot(uint8_t keyslot, uint8_t keyslot_type)
{
	if (keyslot >= MAX_PRIME_KEY_SLOT_SUPPORTED)
		return;

	if (keyslot_type == HMAC_KEYSLOT)
		hmac_keyslot_map |= (1ULL << keyslot);
	else if (keyslot_type == AES_KEYSLOT)
		aes_keyslot_map |= (1ULL << keyslot);
}

void release_keyslot(uint64_t keyslot_mask, uint8_t keyslot_type)
{
	struct uio_prime_mu *prime_mu = get_uio_prime_mu();
	uint64_t *map;
	uint8_t key_type;
	int keyslot;

	/*
	 * Unloading is what frees a slot: a key stays loaded across a close of
	 * the service, so a slot left behind here is lost until the engine is
	 * reset. Loading zeros over it, which is what this used to do, would
	 * now take a further slot instead of clearing one, the firmware
	 * allocating a fresh slot for every load.
	 */
	if (keyslot_type == HMAC_KEYSLOT) {
		map = &hmac_keyslot_map;
		key_type = PRIME_KEY_TYPE_HMAC;
	} else if (keyslot_type == AES_KEYSLOT) {
		map = &aes_keyslot_map;
		key_type = PRIME_KEY_TYPE_AES;
	} else {
		return;
	}

	// Iterate through all 64 bits
	for (keyslot = 0; keyslot < MAX_PRIME_KEY_SLOT_SUPPORTED; keyslot++) {
		// Check if bit is set
		if (!(keyslot_mask & (1ULL << keyslot)))
			continue;

		if (prime_unload_key(prime_mu->base, keyslot, key_type)) {
			/*
			 * The key is still in the slot, so the record of it is
			 * kept: dropping it here would lose the slot for good,
			 * where leaving it set lets a later release try again.
			 */
			printf("Failed to unload %s keyslot %d\n",
			       keyslot_type == HMAC_KEYSLOT ? "HMAC" : "AES",
			       keyslot);
			continue;
		}

		*map &= ~(1ULL << keyslot);
	}
}

/*
 * Retry the slots an earlier release could not unload. A session clears its
 * own record once it has asked for a release, so a slot whose unload failed is
 * only remembered here; this is what gives it another attempt rather than
 * leaving it loaded until the engine is reset.
 *
 * Called when the firmware has just answered, so the slots that failed before
 * are worth trying again. One that fails again simply stays recorded.
 */
void retry_keyslots(void)
{
	struct uio_prime_mu *prime_mu = get_uio_prime_mu();
	int keyslot;

	for (keyslot = 0; keyslot < MAX_PRIME_KEY_SLOT_SUPPORTED; keyslot++) {
		if (hmac_keyslot_map & (1ULL << keyslot))
			if (!prime_unload_key(prime_mu->base, keyslot,
					      PRIME_KEY_TYPE_HMAC))
				hmac_keyslot_map &= ~(1ULL << keyslot);

		if (aes_keyslot_map & (1ULL << keyslot))
			if (!prime_unload_key(prime_mu->base, keyslot,
					      PRIME_KEY_TYPE_AES))
				aes_keyslot_map &= ~(1ULL << keyslot);
	}
}
