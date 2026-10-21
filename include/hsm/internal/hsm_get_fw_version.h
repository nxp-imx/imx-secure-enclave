// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2026 NXP
 */

#ifndef HSM_GET_FW_VERSION_H
#define HSM_GET_FW_VERSION_H

#include "common/utils.h"
#include "hsm_handle.h"
#include "hsm_utils.h"

/**
 *  @defgroup group44 GET FW VERSION
 * @{
 */

/**
 * Bit 27 selects how @ref op_get_fw_version_args_t.fw_version is encoded:
 * set means a FW version, cleared means a ROM identifier.
 */
#define HSM_FW_VERSION_IS_FW_RSP(ver)	(((ver) & BIT(27)) != 0u)

/* Set for a dirty build. Reported by both the FW and the ROM. */
#define HSM_FW_VERSION_IS_DIRTY(ver)	(((ver) & BIT(31)) != 0u)

/* Returns (ver >> shift) & mask, or 0 when ver is not a FW response. */
static inline uint32_t hsm_fw_version_field(uint32_t ver, uint32_t shift,
					    uint32_t mask)
{
	return HSM_FW_VERSION_IS_FW_RSP(ver) ? ((ver >> shift) & mask) : 0u;
}

/* Below macros return 0 when HSM_FW_VERSION_IS_FW_RSP() is false. */

#define HSM_FW_VERSION_HOTFIX(ver)	hsm_fw_version_field(ver, 28, 0x3u)

/* Runtime FW, named FW extension (FWext) on i.MX8ULP. */
#define HSM_FW_VERSION_IS_RUNTIME_FW(ver)	\
	(hsm_fw_version_field(ver, 24, 0x1u) != 0u)

/* EdgeLock 2GO provisioning FW. */
#define HSM_FW_VERSION_IS_EL2GO_FW(ver)	\
	(hsm_fw_version_field(ver, 25, 0x1u) != 0u)

/*
 * Major version. Checked against the fuse value to authorize FW execution.
 */
#define HSM_FW_VERSION_MAJOR(ver)	hsm_fw_version_field(ver, 16, 0xFFu)
#define HSM_FW_VERSION_MINOR(ver)	hsm_fw_version_field(ver, 4, 0xFFFu)
#define HSM_FW_VERSION_PATCH(ver)	hsm_fw_version_field(ver, 0, 0xFu)

/* Returns the ROM identifier, or 0 when ver is a FW response. */
static inline uint32_t hsm_rom_identifier(uint32_t ver)
{
	return HSM_FW_VERSION_IS_FW_RSP(ver) ? 0u : (ver & 0xFFFFFFu);
}

#define HSM_ROM_IDENTIFIER(ver)		hsm_rom_identifier(ver)

/**
 * Structure detailing the get FW version operation member arguments
 */
typedef struct {
	uint32_t fw_version;
	//!< EdgeLock Secure Enclave FW version, or the ROM identifier when no
	//!< FW is installed. Use HSM_FW_VERSION_IS_FW_RSP() to tell them apart,
	//!< then decode with the HSM_FW_VERSION_*/HSM_ROM_IDENTIFIER() macros.
	uint32_t commit_sha1;
	//!< First 4 bytes of the Git commit ID (little endian).
} op_get_fw_version_args_t;

/**
 * Get the EdgeLock Secure Enclave FW version.
 * Returns the ROM version if no FW is installed.
 *
 * \param session_hdl handle identifying the session. SE lib service handle
 *        can be used too, instead of session_hdl.
 * \param args pointer to the structure containing the function arguments.
 *
 * \return error code
 */
hsm_err_t hsm_get_fw_version(hsm_hdl_t session_hdl,
			     op_get_fw_version_args_t *args);

/** @} end of GET FW VERSION operation */
#endif
