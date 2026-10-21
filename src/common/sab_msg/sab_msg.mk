# SPDX-License-Identifier: BSD-3-Clause
# Copyright 2022-2026 NXP
#

include $(PLAT_PATH)/sab_msg.def
SAB_RCVMSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_process_msg.o \
		$(PLAT_COMMON_PATH)/sab_msg/sab_init_nvm_msg.o

# MT_SAB_STORAGE_STATUS is using the same API as that of
# sab_storage_open. Having the support of fetching the
# NVM status is only possible if SAB_STORAGE_OPEN is supported.
ifneq (${MT_SAB_STORAGE_OPEN},0x0)

DEFINES		+=	-DMT_SAB_STORAGE_OPEN=${MT_SAB_STORAGE_OPEN}
ifneq (${MT_SAB_STORAGE_STATUS},0x0)
DEFINES		+=	-DMT_SAB_STORAGE_STATUS=${MT_SAB_STORAGE_STATUS}
endif

SAB_RCVMSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_storage_open.o
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_storage_open.o
endif

ifneq (${MT_SAB_STORAGE_CLOSE},0x0)
DEFINES		+=	-DMT_SAB_STORAGE_CLOSE=${MT_SAB_STORAGE_CLOSE}
SAB_RCVMSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_storage_close.o
endif

ifneq (${MT_SAB_STORAGE_MASTER_IMPORT},0x0)
DEFINES		+=	-DMT_SAB_STORAGE_MASTER_IMPORT=${MT_SAB_STORAGE_MASTER_IMPORT}
SAB_RCVMSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_storage_master_import.o
endif

ifneq (${MT_SAB_STORAGE_MASTER_EXPORT_REQ},0x0)
DEFINES		+=	-DMT_SAB_STORAGE_MASTER_EXPORT_REQ=${MT_SAB_STORAGE_MASTER_EXPORT_REQ}
SAB_RCVMSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_storage_master_export.o
endif

ifneq (${MT_SAB_STORAGE_EXPORT_FINISH_REQ},0x0)
DEFINES		+=	-DMT_SAB_STORAGE_EXPORT_FINISH_REQ=${MT_SAB_STORAGE_EXPORT_FINISH_REQ}
SAB_RCVMSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_storage_export_finish.o
endif

CRRM_SAB_MSG_SRC += \
		 $(PLAT_COMMON_PATH)/sab_msg/sab_process_msg.o \
		 $(PLAT_COMMON_PATH)/sab_msg/sab_init_crrm_msg.o \

SHE_SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_process_msg.o \
		$(PLAT_COMMON_PATH)/sab_msg/sab_init_she_msg.o \

SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_process_msg.o \
		$(PLAT_COMMON_PATH)/sab_msg/sab_init_proc_msg.o \

ifneq (${MT_SAB_STORAGE_CHUNK_GET_REQ},0x0)
DEFINES		+=	-DMT_SAB_STORAGE_CHUNK_GET_REQ=${MT_SAB_STORAGE_CHUNK_GET_REQ}
SAB_RCVMSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_storage_get_chunk.o
endif

ifneq (${MT_SAB_STORAGE_CHUNK_GET_DONE_REQ},0x0)
DEFINES		+=	-DMT_SAB_STORAGE_CHUNK_GET_DONE_REQ=${MT_SAB_STORAGE_CHUNK_GET_DONE_REQ}
SAB_RCVMSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_storage_get_chunk_done.o
endif

ifneq (${MT_SAB_STORAGE_CHUNK_DELETE_REQ},0x0)
DEFINES		+=	-DMT_SAB_STORAGE_CHUNK_DELETE_REQ=${MT_SAB_STORAGE_CHUNK_DELETE_REQ}
SAB_RCVMSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_storage_chunk_delete.o
endif


ifneq (${MT_SAB_STORAGE_CHUNK_EXPORT_REQ},0x0)
DEFINES		+=	-DMT_SAB_STORAGE_CHUNK_EXPORT_REQ=${MT_SAB_STORAGE_CHUNK_EXPORT_REQ}
SAB_RCVMSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_storage_chunk_export.o
endif

ifneq (${MT_SAB_SIGN_GEN},0x0)
DEFINES		+=	-DMT_SAB_SIGN_GEN=${MT_SAB_SIGN_GEN}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_sign_gen.o
endif

ifneq (${MT_SAB_SIGN_PREPARE},0x0)
DEFINES		+=	-DMT_SAB_SIGN_PREPARE=${MT_SAB_SIGN_PREPARE}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_sign_prepare.o
endif

ifneq (${MT_SAB_VERIFY_SIGN},0x0)
DEFINES		+=	-DMT_SAB_VERIFY_SIGN=${MT_SAB_VERIFY_SIGN}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_verify_sign.o
endif

ifneq (${MT_SAB_LC_UPDATE},0x0)
DEFINES		+=	-DMT_SAB_LC_UPDATE=${MT_SAB_LC_UPDATE}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_lc_update.o
endif

ifneq (${MT_SAB_GET_EVENT},0x0)
DEFINES		+=	-DMT_SAB_GET_EVENT=${MT_SAB_GET_EVENT}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_get_event.o
endif

ifneq (${MT_SAB_GET_FW_VERSION},0x0)
DEFINES		+=	-DMT_SAB_GET_FW_VERSION=${MT_SAB_GET_FW_VERSION}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_get_fw_version.o
endif

ifneq (${MT_SAB_GEN_ELE_KEY_BLOB},0x0)
DEFINES		+=	-DMT_SAB_GEN_ELE_KEY_BLOB=${MT_SAB_GEN_ELE_KEY_BLOB}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_gen_ele_key_blob.o
endif

ifneq (${MT_SAB_BLOB_UNBLOB},0x0)
DEFINES		+=	-DMT_SAB_BLOB_UNBLOB=${MT_SAB_BLOB_UNBLOB}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_blob_unblob.o
endif

ifneq (${MT_SAB_BOOT_STAGE},0x0)
DEFINES		+=	-DMT_SAB_BOOT_STAGE=${MT_SAB_BOOT_STAGE}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_bsctx_ops.o
endif

ifneq (${MT_SAB_COMMIT},0x0)
DEFINES		+=	-DMT_SAB_COMMIT=${MT_SAB_COMMIT}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_commit.o
endif

ifneq (${MT_SAB_DEBUG_DUMP},0x0)
DEFINES		+=	-DMT_SAB_DEBUG_DUMP=${MT_SAB_DEBUG_DUMP}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_debug_dump.o
endif

ifneq (${MT_SAB_PUB_KEY_ATTEST},0x0)
DEFINES		+=	-DMT_SAB_PUB_KEY_ATTEST=${MT_SAB_PUB_KEY_ATTEST}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_pub_key_attest.o
endif

ifneq (${MT_SAB_DEV_ATTEST},0x0)
DEFINES		+=	-DMT_SAB_DEV_ATTEST=${MT_SAB_DEV_ATTEST}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_dev_attest.o
endif

ifneq (${MT_SAB_DEV_GETINFO},0x0)
DEFINES		+=	-DMT_SAB_DEV_GETINFO=${MT_SAB_DEV_GETINFO}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_dev_getinfo.o
CRRM_SAB_MSG_SRC += \
		 $(PLAT_COMMON_PATH)/sab_msg/sab_dev_getinfo.o
endif

ifneq (${MT_SAB_DEV_WRITE_FUSE},0x0)
DEFINES		+=	-DMT_SAB_DEV_WRITE_FUSE=${MT_SAB_DEV_WRITE_FUSE}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_dev_write_fuse.o
endif

ifneq (${MT_SAB_GET_INFO},0x0)
DEFINES		+=	-DMT_SAB_GET_INFO=${MT_SAB_GET_INFO}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_get_info.o
SHE_SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_get_info.o
CRRM_SAB_MSG_SRC += \
		$(PLAT_COMMON_PATH)/sab_msg/sab_get_info.o
endif

ifneq (${MT_SAB_MAC},0x0)
DEFINES		+=	-DMT_SAB_MAC=${MT_SAB_MAC}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_mac.o
SHE_SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_mac.o
endif

ifneq (${MT_SAB_SESSION},0x0)
DEFINES		+=	-DMT_SAB_SESSION=${MT_SAB_SESSION}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_session.o
SHE_SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_session.o
CRRM_SAB_MSG_SRC += \
		 $(PLAT_COMMON_PATH)/sab_msg/sab_session.o
endif

ifneq (${MT_SAB_KEY_STORE},0x0)
DEFINES		+=	-DMT_SAB_KEY_STORE=${MT_SAB_KEY_STORE}
DEFINES		+=	-DMT_SAB_KEY_STORE_REPROV_EN=${MT_SAB_KEY_STORE_REPROV_EN}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_key_store.o
SHE_SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_key_store.o
endif

ifneq (${MT_SAB_KEY_MANAGEMENT},0x0)
DEFINES		+=	-DMT_SAB_KEY_MANAGEMENT=${MT_SAB_KEY_MANAGEMENT}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_key_management.o
endif

ifneq (${MT_SAB_CIPHER},0x0)
DEFINES		+=	-DMT_SAB_CIPHER=${MT_SAB_CIPHER}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_cipher.o
SHE_SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_cipher.o
endif

ifneq (${MT_SAB_DATA_STORAGE},0x0)
DEFINES		+=	-DMT_SAB_DATA_STORAGE=${MT_SAB_DATA_STORAGE}
DEFINES		+=	-DMT_SAB_ENC_DATA_STORAGE=${MT_SAB_ENC_DATA_STORAGE}
DEFINES		+=	-DMT_SAB_DATA_STORAGE_DELETE=${MT_SAB_DATA_STORAGE_DELETE}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_data_storage.o
endif

ifneq (${MT_SAB_HASH_GEN},0x0)
DEFINES		+=	-DMT_SAB_HASH_GEN=${MT_SAB_HASH_GEN}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_hash.o
endif

ifneq (${MT_SAB_RNG},0x0)
DEFINES		+=	-DMT_SAB_RNG=${MT_SAB_RNG}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_rng.o
SHE_SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_rng.o
endif

ifneq (${MT_SAB_KEY_GENERATE},0x0)
DEFINES		+=	-DMT_SAB_KEY_GENERATE=${MT_SAB_KEY_GENERATE}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_key_generate.o
endif

ifneq (${MT_SAB_MANAGE_KEY_GROUP},0x0)
DEFINES		+=	-DMT_SAB_MANAGE_KEY_GROUP=${MT_SAB_MANAGE_KEY_GROUP}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_manage_key_group.o
endif

ifneq (${MT_SAB_GC_AKEY_GEN},0x0)
DEFINES		+=	-DMT_SAB_GC_AKEY_GEN=${MT_SAB_GC_AKEY_GEN}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_gc_akey_gen.o
endif

ifneq (${MT_SAB_GC_ACRYPTO},0x0)
DEFINES		+=	-DMT_SAB_GC_ACRYPTO=${MT_SAB_GC_ACRYPTO}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_gc_acrypto.o
endif

ifneq (${MT_SAB_GC_CIPHER},0x0)
DEFINES		+=	-DMT_SAB_GC_CIPHER=${MT_SAB_GC_CIPHER}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_gc_cipher.o
endif

ifneq (${MT_SAB_GC_AEAD},0x0)
DEFINES		+=	-DMT_SAB_GC_AEAD=${MT_SAB_GC_AEAD}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_gc_aead.o
endif

ifneq (${MT_SAB_KEY_GEN_EXT},0x0)
DEFINES		+=	-DMT_SAB_KEY_GEN_EXT=${MT_SAB_KEY_GEN_EXT}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_key_gen_ext.o
endif

ifneq (${MT_SAB_IMPORT_KEY},0x0)
DEFINES		+=	-DMT_SAB_IMPORT_KEY=${MT_SAB_IMPORT_KEY}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_import_key.o
endif

ifneq (${MT_SAB_DELETE_KEY},0x0)
DEFINES		+=	-DMT_SAB_DELETE_KEY=${MT_SAB_DELETE_KEY}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_delete_key.o
endif

ifneq (${MT_SAB_MANAGE_KEY},0x0)
DEFINES		+=	-DMT_SAB_MANAGE_KEY=${MT_SAB_MANAGE_KEY}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_managekey.o
endif

ifneq (${MT_SAB_GET_KEY_ATTR},0x0)
DEFINES		+=	-DMT_SAB_GET_KEY_ATTR=${MT_SAB_GET_KEY_ATTR}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_get_key_attr.o
endif

ifneq (${MT_SAB_KEY_RECOVERY},0x0)
DEFINES		+=	-DMT_SAB_KEY_RECOVERY=${MT_SAB_KEY_RECOVERY}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_key_recovery.o
endif

ifneq (${MT_SAB_AUTH_ENC},0x0)
DEFINES		+=	-DMT_SAB_AUTH_ENC=${MT_SAB_AUTH_ENC}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_auth_enc.o
endif

ifneq (${MT_SAB_AUTH_ENC_NEW},0x0)
DEFINES		+=	-DMT_SAB_AUTH_ENC_NEW=${MT_SAB_AUTH_ENC_NEW}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_auth_enc.o
endif

ifneq (${MT_SAB_KEY_GENERIC_CRYPTO},0x0)
DEFINES		+=	-DMT_SAB_KEY_GENERIC_CRYPTO=${MT_SAB_KEY_GENERIC_CRYPTO}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_key_generic_crypto.o
endif

ifneq (${MT_SAB_ROOT_KEK_EXPORT},0x0)
DEFINES		+=	-DMT_SAB_ROOT_KEK_EXPORT=${MT_SAB_ROOT_KEK_EXPORT}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_root_kek_export.o
endif

ifneq (${MT_SAB_PUB_KEY_RECONSTRUCTION},0x0)
DEFINES		+=	-DMT_SAB_PUB_KEY_RECONSTRUCTION=${MT_SAB_PUB_KEY_RECONSTRUCTION}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_pub_key_reconstruction.o
endif

ifneq (${MT_SAB_PUB_KEY_DECOMPRESSION},0x0)
DEFINES		+=	-DMT_SAB_PUB_KEY_DECOMPRESSION=${MT_SAB_PUB_KEY_DECOMPRESSION}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_pub_key_decompression.o
endif

ifneq (${MT_SAB_IMPORT_PUB_KEY},0x0)
DEFINES		+=	-DMT_SAB_IMPORT_PUB_KEY=${MT_SAB_IMPORT_PUB_KEY}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_import_pub_key.o
endif

ifneq (${MT_SAB_TLS_FINISH},0x0)
DEFINES		+=	-DMT_SAB_TLS_FINISH=${MT_SAB_TLS_FINISH}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_tls_finish.o
endif

ifneq (${MT_SAB_BUT},0x0)
DEFINES		+=	-DMT_SAB_BUT=${MT_SAB_BUT}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_butterfly.o
endif

ifneq (${MT_SAB_ST_BUT},0x0)
DEFINES		+=	-DMT_SAB_ST_BUT=${MT_SAB_ST_BUT}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_st_butterfly.o
endif

ifneq (${MT_SAB_ECIES},0x0)
DEFINES		+=	-DMT_SAB_ECIES=${MT_SAB_ECIES}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_ecies.o
endif

ifneq (${MT_SAB_SM2_ECES},0x0)
DEFINES		+=	-DMT_SAB_SM2_ECES=${MT_SAB_SM2_ECES}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_sm2_eces.o
endif

ifneq (${MT_SAB_SM2_GET_Z},0x0)
DEFINES		+=	-DMT_SAB_SM2_GET_Z=${MT_SAB_SM2_GET_Z}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_sm2_get_z.o
endif

ifneq (${MT_SAB_KEY_EXCHANGE},0x0)
DEFINES		+=	-DMT_SAB_KEY_EXCHANGE=${MT_SAB_KEY_EXCHANGE}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_key_exchange.o
endif

ifneq (${MT_SAB_KEY_AGREEMENT},0x0)
DEFINES		+=	-DMT_SAB_KEY_AGREEMENT=${MT_SAB_KEY_AGREEMENT}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_key_agreement.o
endif

ifneq (${MT_SAB_KEY_DERIVATION},0x0)
DEFINES		+=	-DMT_SAB_KEY_DERIVATION=${MT_SAB_KEY_DERIVATION}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_key_derivation.o
endif

ifneq (${MT_SAB_INJECT_ENTROPY},0x0)
DEFINES		+=	-DMT_SAB_INJECT_ENTROPY=${MT_SAB_INJECT_ENTROPY}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_inject_entropy.o
endif

ifneq (${MT_SAB_SHARED_BUF},0x0)
DEFINES		+=	-DMT_SAB_SHARED_BUF=${MT_SAB_SHARED_BUF}
SHE_SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_shared_buf.o
endif

ifneq (${MT_SAB_UTILS},0x0)
DEFINES		+=	-DMT_SAB_UTILS=${MT_SAB_UTILS}
SHE_SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_utils_service.o
endif

ifneq (${MT_SAB_GET_STATUS},0x0)
DEFINES		+=	-DMT_SAB_GET_STATUS=${MT_SAB_GET_STATUS}
SHE_SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_get_status.o
endif

ifneq (${MT_SAB_KEY_UPDATE},0x0)
DEFINES		+=	-DMT_SAB_KEY_UPDATE=${MT_SAB_KEY_UPDATE}
SHE_SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_key_update.o
endif

ifneq (${MT_SAB_PLAIN_KEY},0x0)
DEFINES		+=	-DMT_SAB_PLAIN_KEY=${MT_SAB_PLAIN_KEY}
SHE_SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_load_plain_key.o \
		$(PLAT_COMMON_PATH)/sab_msg/sab_export_plain_key.o
endif

ifneq (${MT_SAB_FAST_MAC},0x0)
DEFINES		+=	-DMT_SAB_FAST_MAC=${MT_SAB_FAST_MAC}
SHE_SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_fast_mac.o
endif

ifneq (${MT_SAB_FAST_MAC_MUBUFF},0x0)
DEFINES		+=	-DMT_SAB_FAST_MAC_MUBUFF=${MT_SAB_FAST_MAC_MUBUFF}
SHE_SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_fast_mac_mubuff.o
endif

ifneq (${MT_SAB_FAST_MAC_MUBUFF_V2},0x0)
DEFINES		+=	-DMT_SAB_FAST_MAC_MUBUFF_V2=${MT_SAB_FAST_MAC_MUBUFF_V2}
SHE_SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_fast_mac_mubuff_v2.o
endif

ifneq (${MT_SAB_DEV_MONO_COUNTER},0x0)
DEFINES		+=	-DMT_SAB_DEV_MONO_COUNTER=${MT_SAB_DEV_MONO_COUNTER}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_dev_mono_counter.o
endif

ifneq (${MT_SAB_GET_ID},0x0)
DEFINES		+=	-DMT_SAB_GET_ID=${MT_SAB_GET_ID}
SHE_SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_get_id.o
endif

ifneq (${MT_SAB_BOOT_MODE},0x0)
DEFINES		+=	-DMT_SAB_BOOT_MODE=${MT_SAB_BOOT_MODE}
CRRM_SAB_MSG_SRC += \
		 $(PLAT_COMMON_PATH)/sab_msg/sab_boot_mode.o
endif

ifneq (${MT_SAB_GET_AWDT_STATUS},0x0)
DEFINES		+=	-DMT_SAB_GET_AWDT_STATUS=${MT_SAB_GET_AWDT_STATUS}
CRRM_SAB_MSG_SRC += \
		 $(PLAT_COMMON_PATH)/sab_msg/sab_get_AWDT_status.o
endif

ifneq (${MT_SAB_GET_NONCE},0x0)
DEFINES		+=	-DMT_SAB_GET_NONCE=${MT_SAB_GET_NONCE}
CRRM_SAB_MSG_SRC += \
		 $(PLAT_COMMON_PATH)/sab_msg/sab_get_nonce.o
endif

ifneq (${MT_SAB_REFRESH_AWDT},0x0)
DEFINES		+=	-DMT_SAB_REFRESH_AWDT=${MT_SAB_REFRESH_AWDT}
CRRM_SAB_MSG_SRC += \
		 $(PLAT_COMMON_PATH)/sab_msg/sab_refresh_AWDT.o
endif

ifneq (${MT_SAB_DEV_ELE_RESET},0x0)
DEFINES		+=	-DMT_SAB_DEV_ELE_RESET=${MT_SAB_DEV_ELE_RESET}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_dev_ele_reset.o
endif

ifneq (${MT_SAB_ASYMMETRIC_CRYPTO},0x0)
DEFINES		+=	-DMT_SAB_ASYMMETRIC_CRYPTO=${MT_SAB_ASYMMETRIC_CRYPTO}
SAB_MSG_SRC	+= \
		$(PLAT_COMMON_PATH)/sab_msg/sab_asymmetric_crypto.o
endif

PRIME_SAB_MSG_SRC += \
		$(PLAT_COMMON_PATH)/sab_msg/sab_prime_init.o \
		$(PLAT_COMMON_PATH)/sab_msg/sab_prime_service.o \
		$(PLAT_COMMON_PATH)/sab_msg/sab_prime_process_msg.o \
		$(PLAT_COMMON_PATH)/sab_msg/sab_prime_crypt.o \
		$(PLAT_COMMON_PATH)/sab_msg/sab_prime_api.o \
		$(PLAT_COMMON_PATH)/sab_msg/sab_prime_aes.o \
		$(PLAT_COMMON_PATH)/sab_msg/sab_prime_mac.o \
		$(PLAT_COMMON_PATH)/sab_msg/sab_prime_info.o \


OBJECTS		+= $(SAB_MSG_SRC) \
		$(SAB_RCVMSG_SRC) \
		$(SHE_SAB_MSG_SRC) \
		$(CRRM_SAB_MSG_SRC) \
		$(PRIME_SAB_MSG_SRC) \
		$(PLAT_COMMON_PATH)/sab_msg/sab_session.o

INCLUDE_PATHS	+= \
		-I${PLAT_COMMON_PATH}/sab_msg/include \
		-I$(PLAT_PATH)
