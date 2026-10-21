// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2026 NXP
 */

#include "internal/hsm_get_fw_version.h"

#include "sab_get_fw_version.h"

uint32_t prepare_msg_get_fw_version(void *phdl, void *cmd_buf, void *rsp_buf,
				    uint32_t *cmd_msg_sz, uint32_t *rsp_msg_sz,
				    uint32_t msg_hdl, void *args)
{
	*cmd_msg_sz = sizeof(struct rom_cmd_get_fw_version_msg);
	*rsp_msg_sz = sizeof(struct rom_cmd_get_fw_version_rsp);

	return SAB_LIB_STATUS(SAB_LIB_SUCCESS);
}

uint32_t proc_msg_rsp_get_fw_version(void *rsp_buf, void *args)
{
	struct rom_cmd_get_fw_version_rsp *rsp =
			(struct rom_cmd_get_fw_version_rsp *)rsp_buf;
	op_get_fw_version_args_t *op_args = (op_get_fw_version_args_t *)args;

	if (!op_args)
		return SAB_LIB_STATUS(SAB_LIB_RSP_PROC_FAIL);

	op_args->fw_version = rsp->fw_version;
	op_args->commit_sha1 = rsp->commit_sha1;

	return SAB_LIB_STATUS(SAB_LIB_SUCCESS);
}
