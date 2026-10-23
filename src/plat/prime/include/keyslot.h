// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2026 NXP
 */

#ifndef KEYSLOT_H
#define KEYSLOT_H

#include <linux/ioctl.h>
#include <stdint.h>

#include "prime.h"

#define KEYSLOT_NOT_AVAILABLE		0xFF

#define HMAC_KEYSLOT			0x1
#define AES_KEYSLOT			0x2

/*
 * The firmware allocates key slots, so there is nothing to claim here: a load
 * reports the slot it was given. The slots a session holds are tracked in its
 * own handle, and free_keyslot() releases them on teardown through
 * release_keyslot().
 *
 * What is tracked here is the unloads still owed to the firmware. An unload is
 * the only thing that frees a slot, so one that failed has to be asked for
 * again or the slot is lost until the engine is reset: release_keyslot()
 * records it and retry_keyslots() drains it. mark_keyslot() clears the record
 * for a slot the firmware has just handed out, that slot having been free.
 */
void mark_keyslot(uint8_t keyslot, uint8_t keyslot_type);
void release_keyslot(uint64_t mask, uint8_t keyslot_type);
void retry_keyslots(void);

#endif /* KEYSLOT_H */
