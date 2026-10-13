// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2026 NXP
 */

#include <stdio.h>

#include "internal/hsm_handle.h"
#include "internal/hsm_inject_entropy.h"

#include "sab_process_msg.h"
#include "se_lib_serv_intern.h"

hsm_err_t hsm_inject_entropy(hsm_hdl_t session_hdl,
			     op_inject_entropy_args_t *args)
{
	uint32_t lib_err;
	struct se_lib_service_hdl_s *se_lib_serv_ptr;
	struct hsm_session_hdl_s *sess_ptr;
	hsm_err_t err = HSM_GENERAL_ERROR;
	uint32_t rsp_code = SAB_NO_MESSAGE_RATING;
	struct plat_os_abs_hdl *phdl;
	uint32_t mu_type;

	do {
		if (!args)
			break;

		if (!session_hdl) {
			err = HSM_UNKNOWN_HANDLE;
			break;
		}

		sess_ptr = session_hdl_to_ptr(session_hdl);
		if (!sess_ptr) {
			err = HSM_UNKNOWN_HANDLE;

			se_lib_serv_ptr = se_lib_serv_hdl_to_ptr(session_hdl);
			if (!se_lib_serv_ptr || !se_lib_serv_ptr->phdl)
				break;

			phdl = se_lib_serv_ptr->phdl;
			mu_type = se_lib_serv_ptr->mu_type;
		} else {
			phdl = sess_ptr->phdl;
			mu_type = sess_ptr->mu_type;
		}

		lib_err = process_sab_msg(phdl,
					  mu_type,
					  SAB_RNG_INJECT_ENTROPY_REQ,
					  MT_SAB_INJECT_ENTROPY,
					  (uint32_t)session_hdl,
					  args, &rsp_code);

		err = lib_err_to_hsm_err(lib_err);
		if (err != HSM_NO_ERROR)
			break;

		err = sab_rating_to_hsm_err(rsp_code, phdl);
		if (err != HSM_NO_ERROR)
			se_err("HSM RSP Error: SAB_RNG_INJECT_ENTROPY_REQ [0x%x].\n",
			       err);

	} while (false);

	return err;
}
