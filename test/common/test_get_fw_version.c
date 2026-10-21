// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2026 NXP
 */

#include <stdio.h>
#include <stdint.h>

#include "hsm_api.h"
#include "test_common.h"

#ifdef PSA_COMPLIANT
void print_fw_version(op_get_fw_version_args_t *args)
{
	uint32_t ver = args->fw_version;

	printf("Response Type         : %s\n",
	       HSM_FW_VERSION_IS_FW_RSP(ver) ? "FW" : "ROM");

	if (HSM_FW_VERSION_IS_FW_RSP(ver)) {
		printf("FW Version            : %u.%u.%u\n",
		       HSM_FW_VERSION_MAJOR(ver),
		       HSM_FW_VERSION_MINOR(ver),
		       HSM_FW_VERSION_PATCH(ver));
		printf("Hotfix Version        : %u\n",
		       HSM_FW_VERSION_HOTFIX(ver));
		printf("Runtime FW            : %s\n",
		       HSM_FW_VERSION_IS_RUNTIME_FW(ver) ? "Yes" : "No");
		printf("EdgeLock 2GO FW       : %s\n",
		       HSM_FW_VERSION_IS_EL2GO_FW(ver) ? "Yes" : "No");
	} else {
		/* No FW installed, the ROM reports its own identifier. */
		printf("ROM Identifier        : 0x%06x\n",
		       HSM_ROM_IDENTIFIER(ver));
	}

	printf("Dirty Build           : %s\n",
	       HSM_FW_VERSION_IS_DIRTY(ver) ? "Yes" : "No");
	printf("Commit sha1           : 0x%08x\n", args->commit_sha1);
}

uint8_t test_get_fw_version(hsm_hdl_t sess_hdl)
{
	op_get_fw_version_args_t args = {0};
	hsm_err_t err;

	printf("\n----------------------------------------------------------\n");
	printf("Get FW Version");
	printf("\n----------------------------------------------------------\n");

	err = hsm_get_fw_version(sess_hdl, &args);
	if (err != HSM_NO_ERROR) {
		printf("\nhsm_get_fw_version err: 0x%x. --> FAILED\n", err);
		return TEST_FAILED;
	}

	printf("\nhsm_get_fw_version --> SUCCESS\n");
	printf("Raw Version Word      : 0x%08x\n", args.fw_version);
	print_fw_version(&args);

	printf("\n----------------------------------------------------------\n");

	return TEST_SUCCESS;
}
#endif
