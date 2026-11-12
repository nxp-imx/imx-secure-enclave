// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2019-2023, 2026 NXP
 */

#include "sab_common_err.h"
#include "sab_messaging.h"

#include "plat_os_abs.h"
#include "plat_utils.h"

void set_phy_addr_to_words(uint32_t *lsb, uint32_t *msb, uint64_t phy_addr)
{
	if (lsb)
		*lsb = (uint32_t)(phy_addr & 0xFFFFFFFF);

	if (msb)
		*msb = (uint32_t)((phy_addr >> 32) & 0xFFFFFFFF);
}

uint32_t set_data_buf_addr(void *phdl, uint32_t *lsb, uint32_t *msb,
			   uint8_t *src, uint32_t size, uint32_t flags)
{
	uint64_t phy_addr = 0;
	uint32_t ret;

	ret = plat_os_abs_data_buf_v2((struct plat_os_abs_hdl *)phdl,
				      &phy_addr, src, size, flags);
	if (ret != PLAT_SUCCESS)
		phy_addr = 0;

	set_phy_addr_to_words(lsb, msb, phy_addr);

	return ret;
}
