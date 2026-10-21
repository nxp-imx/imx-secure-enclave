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
 * reports the slot it was given, and mark_keyslot() records it so that a
 * session which did not unload it itself still releases it on teardown.
 *
 * A slot whose unload failed stays recorded, the key still being in it;
 * retry_keyslots() gives those another attempt.
 */
void mark_keyslot(uint8_t keyslot, uint8_t keyslot_type);
void release_keyslot(uint64_t mask, uint8_t keyslot_type);
void retry_keyslots(void);

#endif /* KEYSLOT_H */
