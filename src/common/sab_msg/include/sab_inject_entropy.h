// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2026 NXP
 */

#ifndef SAB_INJECT_ENTROPY_H
#define SAB_INJECT_ENTROPY_H

#include <stdint.h>

#include "sab_msg_def.h"

struct sab_cmd_inject_entropy_msg {
	struct sab_mu_hdr hdr;
	uint16_t reserved;
	uint16_t flags;
	uint32_t entropy_addr;
	uint32_t entropy_size;
};

struct sab_cmd_inject_entropy_rsp {
	struct sab_mu_hdr hdr;
	uint32_t rsp_code;
};

uint32_t prepare_msg_inject_entropy(void *phdl,
				    void *cmd_buf,
				    void *rsp_buf,
				    uint32_t *cmd_msg_sz,
				    uint32_t *rsp_msg_sz,
				    uint32_t msg_hdl,
				    void *args);

uint32_t proc_msg_rsp_inject_entropy(void *rsp_buf, void *args);
#endif
