// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2019-2023, 2026 NXP
 */

#ifndef SAB_MESSAGING_H
#define SAB_MESSAGING_H

#include "plat_os_abs.h"

uint32_t sab_get_info(struct plat_os_abs_hdl *phdl,
		      uint32_t session_handle,
		      uint32_t mu_type,
		      uint32_t *user_sab_id,
		      uint8_t *chip_unique_id,
		      uint16_t *chip_monotonic_counter,
		      uint16_t *chip_life_cycle,
		      uint32_t *version,
		      uint32_t *version_ext,
		      uint8_t *fips_mode);

uint32_t get_lib_version(void);
void set_phy_addr_to_words(uint32_t *lsb, uint32_t *msb, uint64_t phy_addr);

/**
 * Set up a command data buffer and store its address in the message.
 *
 * Wraps plat_os_abs_data_buf_v2() for message builders.  A buffer of zero
 * size or with no data pointer is optional and gets address 0.  If the
 * set-up fails, the address words are cleared and the platform error is
 * returned: the builder must then fail the command and not send it, since a
 * non-zero size with address 0 would hand the firmware a NULL buffer.
 *
 * \param phdl session platform handle.
 * \param lsb, msb address words in the message; msb may be NULL.
 * \param src data buffer.
 * \param size buffer size in bytes.
 * \param flags DATA_BUF_* flags.
 *
 * \return PLAT_SUCCESS, or the plat_os_abs_data_buf_v2() error.
 */
uint32_t set_data_buf_addr(void *phdl, uint32_t *lsb, uint32_t *msb,
			   uint8_t *src, uint32_t size, uint32_t flags);
#endif
