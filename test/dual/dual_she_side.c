// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2026 NXP
 */

/*
 * SHE side of the dual-library test (SHE0). Compiled without -DPSA_COMPLIANT
 * against the she_api.h. SHE0 needs the SHE NVM daemon started with
 * config_id=0xC8.
 *
 * Argument values follow test/she/she_test_common.c, she_test_key_update.c,
 * she_test_mac.c and she_test_cipher.c.
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "she_api.h"
#include "common/global_info.h"
#include "dual_lib_test.h"

/*
 * SHE memory update protocol messages for SHE_MASTER_ECU_KEY, from
 * test/she/she_test_key_update.c. M3 authenticates M1|M2, so these cannot be
 * arbitrary values.
 */
static const uint8_t m1_ecu[SHE_KEY_SIZE_IN_BYTES] = {
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11 };
static const uint8_t m2_ecu[2 * SHE_KEY_SIZE_IN_BYTES] = {
	0xFF, 0x8B, 0x75, 0xF7, 0x3E, 0x6A, 0xD5, 0xA1,
	0x72, 0x94, 0x23, 0xC6, 0xE9, 0x31, 0x1F, 0x1A,
	0x7B, 0x15, 0x20, 0x23, 0xF0, 0x3F, 0xA3, 0x56,
	0xA3, 0x3F, 0x10, 0x1C, 0x3E, 0x81, 0x95, 0xFE };
static const uint8_t m3_ecu[SHE_KEY_SIZE_IN_BYTES] = {
	0x7B, 0x7B, 0x9D, 0xE2, 0xCE, 0xF6, 0xC5, 0xC1,
	0x43, 0xCF, 0xF2, 0x64, 0x8B, 0xF3, 0x1B, 0x2F };

int dual_she_exercise(struct dual_results *res, uint16_t mono_counter,
		      const char **lf_str_out)
{
	const char *lf_str;
	int lf_ok;
	open_session_args_t sess_args = { 0 };
	open_svc_key_store_args_t ks_args = { 0 };
	op_open_utils_args_t utils_args = { 0 };
	open_svc_cipher_args_t cipher_args = { 0 };
	open_svc_mac_args_t mac_args = { 0 };
	op_cipher_one_go_args_t cipher_op = { 0 };
	op_mac_one_go_args_t mac_op = { 0 };
	op_load_plain_key_args_t plain_key = { 0 };
	op_key_update_ext_args_t kupd_ext = { 0 };
	she_mac_verification_status_t status = 0;
	she_hdl_t sess = 0, ks = 0, utils = 0, cipher = 0, mac = 0;
	uint8_t m4[2 * SHE_KEY_SIZE_IN_BYTES] = { 0 };
	uint8_t m5[SHE_KEY_SIZE_IN_BYTES] = { 0 };
	uint8_t pt[SHE_KEY_SIZE_IN_BYTES];
	uint8_t ct[SHE_KEY_SIZE_IN_BYTES] = { 0 };
	uint8_t mac_out[SHE_MAC_SIZE] = { 0 };
	uint8_t payload[32];
	uint32_t rating;
	int mac_len = -1;
	she_err_t err;

	memset(pt, 0x11, sizeof(pt));
	memset(payload, 0xA5, sizeof(payload));

	sess_args.mu_type = V2X_SHE;	/* SHE0 */
	err = she_open_session(&sess_args, &sess);
	DUAL_STEP(res, "she_open_session", err == SHE_NO_ERROR, err);
	dual_print("she_open_session", "SHE0 session handle : 0x%x\n", sess);
	DUAL_VERDICT("she_open_session", err == SHE_NO_ERROR);
	if (err != SHE_NO_ERROR) {
		DUAL_SKIP(res, "get_soc_lf_str(she_)");
		DUAL_SKIP(res, "she_get_last_rating_code");
		DUAL_SKIP(res, "she_open_key_store_service");
		DUAL_SKIP(res, "she_open_utils");
		DUAL_SKIP(res, "she_load_plain_key");
		DUAL_SKIP(res, "she_key_update");
		DUAL_SKIP(res, "she_key_update_ext");
		DUAL_SKIP(res, "she_open_cipher_service");
		DUAL_SKIP(res, "she_cipher_one_go");
		DUAL_SKIP(res, "she_close_cipher_service");
		DUAL_SKIP(res, "she_open_mac_service");
		DUAL_SKIP(res, "she_mac_one_go(generate)");
		DUAL_SKIP(res, "she_mac_one_go(verify)");
		DUAL_SKIP(res, "she_close_mac_service");
		DUAL_SKIP(res, "she_close_utils");
		DUAL_SKIP(res, "she_close_key_store_service");
		DUAL_SKIP(res, "she_close_session");
		return -1;
	}

	/*
	 * The same call as on the HSM side, but this unit builds with
	 * -DSE_DUAL_LIB=she_, so it resolves to the SHE library's copy and must
	 * decode to a different string, so the caller checks the two sides
	 * disagree.
	 */
	lf_str = get_soc_lf_str(se_get_chip_lifecycle());
	if (lf_str_out)
		*lf_str_out = lf_str;
	dual_print("get_soc_lf_str", "SHE lifecycle 0x%x : %s\n",
		   se_get_chip_lifecycle(), lf_str ? lf_str : "(null)");
	lf_ok = lf_str && lf_str[0];
	DUAL_STEP(res, "get_soc_lf_str(she_)", lf_ok, 0);
	DUAL_VERDICT("get_soc_lf_str(she_)", lf_ok);

	/*
	 * The rating code reports the last operation's status. It is read here
	 * before any SHE operation, so a non-zero value is carried over from
	 * earlier use of the key store and is reported rather than treated as a
	 * failure of this call.
	 */
	rating = she_get_last_rating_code(sess);
	dual_print("she_get_last_rating_code", "rating code : 0x%x%s\n", rating,
		   rating ? " (carried over from a previous operation)" : "");
	DUAL_STEP(res, "she_get_last_rating_code", 1, rating);
	DUAL_VERDICT("she_get_last_rating_code", 1);

	ks_args.key_store_identifier = 0x5A5A0001u;
	ks_args.authentication_nonce = 0xbec00001u + ks_args.key_store_identifier;
	ks_args.flags = KEY_STORE_OPEN_FLAGS_CREATE |
			KEY_STORE_OPEN_FLAGS_SHE |
			KEY_STORE_OPEN_FLAGS_SET_MAC_LEN;
	ks_args.min_mac_length = 32;
	ks_args.max_updates_number = 300;
	err = she_open_key_store_service(sess, &ks_args);
	if (err == SHE_KEY_STORE_CONFLICT || err == SHE_ID_CONFLICT) {
		ks_args.flags &= ~(KEY_STORE_OPEN_FLAGS_CREATE |
				   KEY_STORE_OPEN_FLAGS_SET_MAC_LEN);
		err = she_open_key_store_service(sess, &ks_args);
	}
	DUAL_STEP(res, "she_open_key_store_service", err == SHE_NO_ERROR, err);
	ks = ks_args.key_store_hdl;
	dual_print("she_open_key_store_service",
		   "key store id : 0x%x flags : 0x%x min mac len : %u handle : 0x%x\n",
		   ks_args.key_store_identifier, ks_args.flags,
		   ks_args.min_mac_length, ks);
	DUAL_VERDICT("she_open_key_store_service", err == SHE_NO_ERROR);

	/* utils, cipher and mac services all open on the key store handle */
	err = she_open_utils(ks, &utils_args);
	DUAL_STEP(res, "she_open_utils", err == SHE_NO_ERROR, err);
	utils = utils_args.utils_handle;
	dual_print("she_open_utils", "handle : 0x%x\n", utils);
	DUAL_VERDICT("she_open_utils", err == SHE_NO_ERROR);

	memset(plain_key.key, 0x33, sizeof(plain_key.key));
	err = she_load_plain_key(utils, &plain_key);
	DUAL_STEP(res, "she_load_plain_key", err == SHE_NO_ERROR, err);
	dual_print("she_load_plain_key", "SHE_RAM_KEY key (%u bytes) : ",
		   SHE_KEY_SIZE_IN_BYTES);
	dual_print_buf(plain_key.key, SHE_KEY_SIZE_IN_BYTES);
	DUAL_VERDICT("she_load_plain_key", err == SHE_NO_ERROR);

	/*
	 * she_key_update() is never called: op_key_update_args_t.flag=0 does not
	 * execute while the monotonic counter is zero, and flag=1 increments that
	 * counter permanently. she_key_update_ext() below does the same update
	 * with the same messages, and its flags field is unrelated to the counter.
	 *
	 * The pointer initialisation type-checks the prototype, so that an
	 * incompatible change to she_key_update() break this file.
	 */
	{
		she_err_t (*unused_key_update)(she_hdl_t, op_key_update_args_t *) =
			she_key_update;

		(void)unused_key_update;
	}

	dual_print("she_key_update",
		   "not called : flag=1 would increment the monotonic counter (now 0x%x)\n",
		   mono_counter);
	DUAL_SKIP(res, "she_key_update");
	DUAL_VERDICT_SKIP("she_key_update");

	memset(m4, 0, sizeof(m4));
	memset(m5, 0, sizeof(m5));
	kupd_ext.utils_handle = utils;
	kupd_ext.key_ext = 0x0;
	kupd_ext.key_id = SHE_MASTER_ECU_KEY;
	kupd_ext.m1 = (uint8_t *)m1_ecu; kupd_ext.m1_size = sizeof(m1_ecu);
	kupd_ext.m2 = (uint8_t *)m2_ecu; kupd_ext.m2_size = sizeof(m2_ecu);
	kupd_ext.m3 = (uint8_t *)m3_ecu; kupd_ext.m3_size = sizeof(m3_ecu);
	kupd_ext.m4 = m4; kupd_ext.m4_size = sizeof(m4);
	kupd_ext.m5 = m5; kupd_ext.m5_size = sizeof(m5);
	err = she_key_update_ext(utils, &kupd_ext);
	DUAL_STEP(res, "she_key_update_ext",
		  err == SHE_NO_ERROR &&
		  !dual_buf_is_zero(m4, (int)kupd_ext.m4_size) &&
		  !dual_buf_is_zero(m5, (int)kupd_ext.m5_size), err);
	dual_print("she_key_update_ext",
		   "key id : 0x%x M1 : %u M2 : %u M3 : %u bytes\n",
		   kupd_ext.key_id, kupd_ext.m1_size, kupd_ext.m2_size,
		   kupd_ext.m3_size);
	/* M4 and M5 are the protocol's response messages */
	dual_print("she_key_update_ext", "M4 (%u bytes) : ", kupd_ext.m4_size);
	dual_print_buf(m4, (int)kupd_ext.m4_size);
	dual_print("she_key_update_ext", "M5 (%u bytes) : ", kupd_ext.m5_size);
	dual_print_buf(m5, (int)kupd_ext.m5_size);
	DUAL_VERDICT("she_key_update_ext",
		     err == SHE_NO_ERROR &&
		     !dual_buf_is_zero(m4, (int)kupd_ext.m4_size) &&
		     !dual_buf_is_zero(m5, (int)kupd_ext.m5_size));

	err = she_open_cipher_service(ks, &cipher_args);
	DUAL_STEP(res, "she_open_cipher_service", err == SHE_NO_ERROR, err);
	cipher = cipher_args.cipher_hdl;
	dual_print("she_open_cipher_service", "handle : 0x%x\n", cipher);
	DUAL_VERDICT("she_open_cipher_service", err == SHE_NO_ERROR);

	cipher_op.key_identifier = SHE_RAM_KEY;
	cipher_op.iv = NULL;
	cipher_op.iv_size = 0u;
	cipher_op.input = pt;
	cipher_op.input_size = sizeof(pt);
	cipher_op.output = ct;
	cipher_op.output_size = sizeof(ct);
	cipher_op.cipher_algo = SHE_CIPHER_ONE_GO_ALGO_AES_ECB;
	cipher_op.flags = SHE_CIPHER_ONE_GO_FLAGS_ENCRYPT;
	err = she_cipher_one_go(cipher, &cipher_op);
	DUAL_STEP(res, "she_cipher_one_go",
		  err == SHE_NO_ERROR && memcmp(ct, pt, sizeof(pt)) != 0, err);
	dual_print("she_cipher_one_go", "algo : AES_ECB encrypt key : SHE_RAM_KEY\n");
	dual_print("she_cipher_one_go", "input  (%u bytes) : ", cipher_op.input_size);
	dual_print_buf(pt, (int)sizeof(pt));
	dual_print("she_cipher_one_go", "output (%u bytes) : ",
		   cipher_op.output_size);
	dual_print_buf(ct, (int)sizeof(ct));
	DUAL_VERDICT("she_cipher_one_go",
		     err == SHE_NO_ERROR && memcmp(ct, pt, sizeof(pt)) != 0);

	if (cipher) {
		err = she_close_cipher_service(cipher);
		DUAL_STEP(res, "she_close_cipher_service", err == SHE_NO_ERROR, err);
		DUAL_VERDICT("she_close_cipher_service", err == SHE_NO_ERROR);
	} else {
		DUAL_SKIP(res, "she_close_cipher_service");
	}

	err = she_open_mac_service(ks, &mac_args);
	DUAL_STEP(res, "she_open_mac_service", err == SHE_NO_ERROR, err);
	mac = mac_args.mac_serv_hdl;
	dual_print("she_open_mac_service", "handle : 0x%x\n", mac);
	DUAL_VERDICT("she_open_mac_service", err == SHE_NO_ERROR);

	/* verify the generated tag, not just that it is non-zero */
	mac_op.key_identifier = SHE_RAM_KEY;
	mac_op.algorithm = SHE_OP_MAC_ONE_GO_ALGO_CMAC;
	mac_op.flags = MAC_OP_FLAGS_MAC_GENERATION;
	mac_op.payload = payload;
	mac_op.payload_size = (uint32_t)sizeof(payload);
	mac_op.mac = mac_out;
	mac_op.mac_size = SHE_MAC_SIZE;
	err = she_mac_one_go(mac, &mac_op, &status);
	DUAL_STEP(res, "she_mac_one_go(generate)",
		  err == SHE_NO_ERROR && !dual_buf_is_zero(mac_out, SHE_MAC_SIZE),
		  err);
	dual_print("she_mac_one_go",
		   "algo : CMAC generate key : SHE_RAM_KEY payload : %u bytes\n",
		   mac_op.payload_size);
	dual_print("she_mac_one_go", "mac (%u bytes) : ", mac_op.mac_size);
	dual_print_buf(mac_out, SHE_MAC_SIZE);
	DUAL_VERDICT("she_mac_one_go(generate)",
		     err == SHE_NO_ERROR &&
		     !dual_buf_is_zero(mac_out, SHE_MAC_SIZE));
	if (err == SHE_NO_ERROR)
		mac_len = (int)mac_op.mac_size;

	memset(&mac_op, 0, sizeof(mac_op));
	mac_op.key_identifier = SHE_RAM_KEY;
	mac_op.algorithm = SHE_OP_MAC_ONE_GO_ALGO_CMAC;
	mac_op.flags = MAC_OP_FLAGS_MAC_VERIFICATION;
	mac_op.payload = payload;
	mac_op.payload_size = (uint32_t)sizeof(payload);
	mac_op.mac = mac_out;
	mac_op.mac_size = SHE_MAC_SIZE;
	status = 0;
	err = she_mac_one_go(mac, &mac_op, &status);
	DUAL_STEP(res, "she_mac_one_go(verify)",
		  err == SHE_NO_ERROR &&
		  status == SHE_MAC_VERIFICATION_STATUS_SUCCESS, err);
	dual_print("she_mac_one_go", "CMAC verify status : 0x%x\n",
		   (unsigned int)status);
	DUAL_VERDICT("she_mac_one_go(verify)",
		     err == SHE_NO_ERROR &&
		     status == SHE_MAC_VERIFICATION_STATUS_SUCCESS);

	if (mac) {
		err = she_close_mac_service(mac);
		DUAL_STEP(res, "she_close_mac_service", err == SHE_NO_ERROR, err);
		DUAL_VERDICT("she_close_mac_service", err == SHE_NO_ERROR);
	} else {
		DUAL_SKIP(res, "she_close_mac_service");
	}

	if (utils) {
		err = she_close_utils(utils);
		DUAL_STEP(res, "she_close_utils", err == SHE_NO_ERROR, err);
		DUAL_VERDICT("she_close_utils", err == SHE_NO_ERROR);
	} else {
		DUAL_SKIP(res, "she_close_utils");
	}

	if (ks) {
		err = she_close_key_store_service(ks);
		DUAL_STEP(res, "she_close_key_store_service", err == SHE_NO_ERROR,
			  err);
		DUAL_VERDICT("she_close_key_store_service", err == SHE_NO_ERROR);
	} else {
		DUAL_SKIP(res, "she_close_key_store_service");
	}

	err = she_close_session(sess);
	DUAL_STEP(res, "she_close_session", err == SHE_NO_ERROR, err);
	DUAL_VERDICT("she_close_session", err == SHE_NO_ERROR);

	return mac_len;
}
