// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2026 NXP
 */

#ifndef SAB_GET_FW_VERSION_H
#define SAB_GET_FW_VERSION_H

#include "sab_msg_def.h"

struct rom_cmd_get_fw_version_msg {
	struct sab_mu_hdr hdr;
};

struct rom_cmd_get_fw_version_rsp {
	struct sab_mu_hdr hdr;
	uint32_t rsp_code;
	uint32_t fw_version;
	uint32_t commit_sha1;
};

uint32_t prepare_msg_get_fw_version(void *phdl, void *cmd_buf, void *rsp_buf,
				    uint32_t *cmd_msg_sz, uint32_t *rsp_msg_sz,
				    uint32_t msg_hdl, void *args);

uint32_t proc_msg_rsp_get_fw_version(void *rsp_buf, void *args);
#endif
