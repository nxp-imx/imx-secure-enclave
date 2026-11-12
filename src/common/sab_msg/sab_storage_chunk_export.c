// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2023, 2025-2026 NXP
 */

#include <errno.h>
#include <stdint.h>

#include "sab_storage_chunk_export.h"
#include "sab_messaging.h"

#include "plat_os_abs.h"
#include "plat_utils.h"

uint32_t parse_cmd_prep_rsp_storage_chunk_export(struct nvm_ctx_st *nvm_ctx_param,
						 void *cmd_buf,
						 void *rsp_buf,
						 uint32_t *cmd_len,
						 uint32_t *rsp_msg_info,
						 void **data,
						 uint32_t *data_sz,
						 uint8_t *prev_cmd_id,
						 uint8_t *next_cmd_id)
{
	uint32_t err;
	uint32_t data_len;
	struct nvm_chunk_hdr *chunk;
	uint32_t blob_size;

	struct sab_cmd_key_store_chunk_export_rsp *resp =
			 (struct sab_cmd_key_store_chunk_export_rsp *)rsp_buf;
	struct sab_cmd_key_store_chunk_export_msg *msg =
			 (struct sab_cmd_key_store_chunk_export_msg *)cmd_buf;

	*prev_cmd_id = msg->hdr.command;
	*next_cmd_id = NEXT_EXPECTED_CMD_NONE;
	resp->rsp_code = SAB_FAILURE_STATUS;

	/* Consistency check of message length. */
	err = (uint32_t)sizeof(struct sab_cmd_key_store_chunk_export_msg);
	if (*cmd_len != err)
		goto out;

	/* Do not execute operation if error is detected in previous steps */
	if (*rsp_msg_info != plat_sab_success_tag(nvm_ctx_param->phdl)) {
		resp->rsp_code = *rsp_msg_info;
		goto out;
	}

	/* Extract length of the blob from the message. */
	blob_size = msg->chunk_size;
	data_len = UINT32_ADD(msg->chunk_size, NVM_HEADER_SZ);

	if (!data_len || msg->chunk_size == 0u || (data_len > 16u * 1024u)) {
		/*
		 * Fixing arbitrary maximum blob size to 16k
		 * for sanity checks.
		 */
		goto out;
	}

	/*
	 * Allocate memory for receiving data.
	 * If allocation failed the response should be sent to platform
	 * with an error code. Process is stopped after.
	 */
	chunk = (struct nvm_chunk_hdr *)plat_os_abs_malloc((uint32_t)
							   sizeof(struct nvm_chunk_hdr));

	if (chunk) {
		chunk->data = plat_os_abs_malloc(data_len);
		if (!chunk->data) {
			plat_os_abs_free(chunk);
			goto out;
		}

		plat_os_abs_memcpy((uint8_t *)&chunk->blob_id, (uint8_t *)&msg->blob_id,
				   sizeof(chunk->blob_id));
		chunk->len = data_len;
	} else {
		goto out;
	}

	if (set_data_buf_addr(nvm_ctx_param->phdl,
			      &resp->chunk_export_address, NULL,
			      BLOB_START_ADDR(chunk->data, NVM_HEADER_SZ),
			      blob_size, 0u) != PLAT_SUCCESS) {
		plat_os_abs_free(chunk->data);
		plat_os_abs_free(chunk);
		goto out;
	}
	resp->rsp_code = plat_sab_success_tag(nvm_ctx_param->phdl);
	/* chunk gets freed in nvm rcv cmd engine */
	*data = (struct nvm_chunk_hdr *)chunk;
	*next_cmd_id = SAB_STORAGE_EXPORT_FINISH_REQ;

out:
	*rsp_msg_info = sizeof(struct sab_cmd_key_store_chunk_export_rsp);

	return resp->rsp_code;
}
