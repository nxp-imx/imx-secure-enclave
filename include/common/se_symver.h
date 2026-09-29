// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2026 NXP
 */

/*
 * Some common public symbols are exported from more than one Secure Enclave
 * library. Each library gets its own copy under a per-library prefix, given by
 * the build as -DSE_DUAL_LIB=<prefix>, and references inside the library are
 * redirected to that copy, so loading two libraries in one process does not make
 * one bind to the other's definition. The bare names stay exported for existing
 * applications.
 *
 * An application that loads both libraries sets SE_DUAL_LIB the same way, per
 * source file, to choose which library's copy that file uses, for example
 * hsm_ or she_.
 */
#ifndef SE_SYMVER_H
#define SE_SYMVER_H

#ifdef SE_DUAL_LIB

/*
 * ## does not expand its operands, so SE_PASTE() adds the indirection that lets
 * SE_DUAL_LIB expand before it is pasted.
 */
#define SE_PASTE2(a, b) a##b
#define SE_PASTE(a, b)  SE_PASTE2(a, b)
#define SE_SYM(name)    SE_PASTE(SE_DUAL_LIB, name)

/*
 * Declare <PREFIX>name as an alias of name, which must be defined in the same
 * translation unit. The unit that defines one of the redirected symbols undoes
 * the redirection for it first, otherwise the redirection would rename the
 * definition and the bare name would disappear. SE_ALIAS() then adds the
 * prefixed name, so the unit provides both.
 */
#define SE_ALIAS(name)							       \
	extern __typeof(name) SE_SYM(name)				       \
		__attribute__((alias(#name), visibility("default")))

/*
 * References to these inside the library resolve to this library's copy.
 */
#define se_lib_open_service        SE_SYM(se_lib_open_service)
#define se_lib_close_service       SE_SYM(se_lib_close_service)
#define populate_global_info       SE_SYM(populate_global_info)
#define is_global_info_populated   SE_SYM(is_global_info_populated)
#define set_global_info_flags      SE_SYM(set_global_info_flags)
#define get_global_info_flags      SE_SYM(get_global_info_flags)
#define show_global_info           SE_SYM(show_global_info)
#define get_soc_id_str             SE_SYM(get_soc_id_str)
#define get_soc_rev_str            SE_SYM(get_soc_rev_str)
#define get_soc_lf_str             SE_SYM(get_soc_lf_str)
#define get_board_type_str         SE_SYM(get_board_type_str)
#define se_get_board_type          SE_SYM(se_get_board_type)
#define se_get_chip_lifecycle      SE_SYM(se_get_chip_lifecycle)
#define se_get_commit_id           SE_SYM(se_get_commit_id)
#define se_get_fips_mode           SE_SYM(se_get_fips_mode)
#define se_get_lib_major_ver       SE_SYM(se_get_lib_major_ver)
#define se_get_lib_minor_ver       SE_SYM(se_get_lib_minor_ver)
#define se_get_lib_newness_ver     SE_SYM(se_get_lib_newness_ver)
#define se_get_lib_version         SE_SYM(se_get_lib_version)
#define se_get_nvm_major_ver       SE_SYM(se_get_nvm_major_ver)
#define se_get_nvm_minor_ver       SE_SYM(se_get_nvm_minor_ver)
#define se_get_nvm_newness_ver     SE_SYM(se_get_nvm_newness_ver)
#define se_get_nvm_version         SE_SYM(se_get_nvm_version)
#define se_get_soc_id              SE_SYM(se_get_soc_id)
#define se_get_soc_rev             SE_SYM(se_get_soc_rev)
#define se_get_srk_revoke_bitmap   SE_SYM(se_get_srk_revoke_bitmap)
#define se_get_info                SE_SYM(se_get_info)
#define se_get_soc_info            SE_SYM(se_get_soc_info)
#define get_perf_timer             SE_SYM(get_perf_timer)

#else

/* no prefix: the bare names are used as they are */
#define SE_ALIAS(name)

#endif

#endif /* SE_SYMVER_H */
