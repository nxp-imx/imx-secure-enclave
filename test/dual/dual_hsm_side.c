// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2026 NXP
 */

/*
 * HSM side of the dual-library test. Compiled with -DPSA_COMPLIANT against the
 * hsm_api.h, so the argument structures have the PSA layout.
 *
 * Argument values follow test/hsm/hsm_test.c and test/common/sign_verify_test.c.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "hsm_api.h"
#include "common/global_info.h"
#include "dual_lib_test.h"

/* ECDSA NIST P256: public key and signature are two 32-byte components each */
#define ECC_NIST_256_PUBKEY_SZ	64
#define ECC_NIST_256_SIG_SZ	64
#define ATTEST_CERT_MAX		1024

static int hsm_tc_generate_keypair(struct dual_results *res, hsm_hdl_t km,
				   const char *tc_name, uint32_t *key_id_out,
				   uint8_t *pub_out, int pub_cap)
{
	op_generate_key_args_t keygen = { 0 };
	hsm_err_t err;

	keygen.key_identifier = key_id_out;
	keygen.out_size = ECC_NIST_256_PUBKEY_SZ;
	keygen.out_key = pub_out;
	keygen.key_group = 1;
	keygen.key_type = HSM_KEY_TYPE_ECC_NIST;
	keygen.bit_key_sz = HSM_KEY_SIZE_ECC_NIST_256;
	keygen.key_lifetime = HSM_SE_KEY_STORAGE_VOLATILE;
	keygen.key_usage = HSM_KEY_USAGE_SIGN_HASH | HSM_KEY_USAGE_VERIFY_HASH;
	keygen.permitted_algo = PERMITTED_ALGO_ECDSA_SHA256;

	if (pub_cap < ECC_NIST_256_PUBKEY_SZ)
		return 0;

	err = hsm_generate_key(km, &keygen);
	if (err == HSM_NO_ERROR) {
		dual_print("hsm_generate_key",
			   "key id : 0x%x ECC_NIST %u bits group : %u\n",
			   *key_id_out, keygen.bit_key_sz, keygen.key_group);
		dual_print("hsm_generate_key", "public key (%u bytes) : ",
			   keygen.out_size);
		dual_print_buf(pub_out, keygen.out_size);
	} else {
		dual_print("hsm_generate_key", "ret : 0x%x\n", err);
	}

	/* Evaluate test result */
	{
		int ok = (err == HSM_NO_ERROR) && keygen.out_size > 0 &&
			 !dual_buf_is_zero(pub_out, keygen.out_size);

		DUAL_STEP(res, tc_name, ok, err);
		DUAL_VERDICT(tc_name, ok);
	}

	return (err == HSM_NO_ERROR) ? (int)keygen.out_size : 0;
}

/*
 * The attestation key must permit the attestation algorithm itself:
 * PERMITTED_ALGO_ATTEST_ECDSA_SHA256, not the plain signing
 * PERMITTED_ALGO_ECDSA_SHA256. Usage and grouping follow
 * test/common/test_pub_key_attest.c.
 */
static int hsm_tc_generate_attest_key(struct dual_results *res, hsm_hdl_t km,
				      uint32_t *key_id_out)
{
	op_generate_key_args_t keygen = { 0 };
	hsm_err_t err;

	keygen.key_identifier = key_id_out;
	keygen.key_group = 33;
	keygen.key_lifetime = HSM_SE_KEY_STORAGE_VOLATILE;
	keygen.key_usage = HSM_KEY_USAGE_SIGN_MSG;
	keygen.permitted_algo = PERMITTED_ALGO_ATTEST_ECDSA_SHA256;
	keygen.key_type = HSM_KEY_TYPE_ECC_NIST;
	keygen.bit_key_sz = HSM_KEY_SIZE_ECC_NIST_256;
	keygen.out_size = 0;
	keygen.out_key = NULL;

	err = hsm_generate_key(km, &keygen);
	if (err == HSM_NO_ERROR)
		dual_print("hsm_generate_key",
			   "attestation key id : 0x%x ECC_NIST %u bits group : %u algo : ATTEST_ECDSA_SHA256\n",
			   *key_id_out, keygen.bit_key_sz, keygen.key_group);
	else
		dual_print("hsm_generate_key", "attestation key ret : 0x%x\n", err);
	DUAL_STEP(res, "hsm_generate_key(attestation key)",
		  err == HSM_NO_ERROR, err);
	DUAL_VERDICT("hsm_generate_key(attestation key)", err == HSM_NO_ERROR);

	return (err == HSM_NO_ERROR) ? 1 : 0;
}

/* returns a certificate as a signed TLV buffer */
static int hsm_tc_pub_key_attest(struct dual_results *res, hsm_hdl_t ks,
				 uint32_t key_id, uint32_t attest_key_id,
				 uint8_t *cert, int cert_cap)
{
	op_pub_key_attest_args_t attest = { 0 };
	static const uint8_t challenge[16] = {
		0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7,
		0x8, 0x9, 0xA, 0xB, 0xC, 0xD, 0xE, 0xF };
	int cert_len, ok;
	hsm_err_t err;

	attest.key_identifier = key_id;
	attest.key_attestation_id = attest_key_id;
	attest.attest_algo = HSM_PKEY_ATTEST_ALGO_ECDSA_SHA256;
	attest.auth_challenge = (uint8_t *)challenge;
	attest.auth_challenge_size = sizeof(challenge);
	attest.certificate = cert;
	attest.certificate_size = (uint32_t)cert_cap;

	err = hsm_do_pub_key_attest(ks, &attest);
	if (err == HSM_OUT_TOO_SMALL && attest.exp_certificate_size > 0 &&
	    attest.exp_certificate_size <= (uint32_t)cert_cap) {
		/* firmware reports the size it needs: retry once with it */
		attest.certificate_size = attest.exp_certificate_size;
		err = hsm_do_pub_key_attest(ks, &attest);
	}
	/* certificate_size is the buffer size; the length written is exp_* */
	cert_len = (int)attest.exp_certificate_size;
	if (cert_len <= 0 || cert_len > cert_cap)
		cert_len = 0;

	ok = (err == HSM_NO_ERROR) && cert_len > 0 &&
	     !dual_buf_is_zero(cert, cert_len);
	if (err == HSM_NO_ERROR) {
		dual_print("hsm_do_pub_key_attest",
			   "key id : 0x%x attested by key id : 0x%x algo : ECDSA_SHA256\n",
			   key_id, attest_key_id);
		dual_print("hsm_do_pub_key_attest", "certificate size : %d bytes\n",
			   cert_len);
		dual_print("hsm_do_pub_key_attest", "certificate : ");
		dual_print_buf(cert, cert_len);
	} else {
		dual_print("hsm_do_pub_key_attest", "ret : 0x%x needs : %u bytes\n",
			   err, attest.exp_certificate_size);
	}
	DUAL_STEP(res, "hsm_do_pub_key_attest", ok, err);
	DUAL_VERDICT("hsm_do_pub_key_attest", ok);

	return ok ? cert_len : 0;
}

int dual_hsm_exercise(struct dual_results *res, uint16_t *mono_counter_out,
		      const char **lf_str_out)
{
	const char *lf_str;
	int lf_ok;
	open_session_args_t sess_args = { 0 };
	open_svc_key_store_args_t ks_args = { 0 };
	open_svc_key_management_args_t km_args = { 0 };
	op_get_info_args_t info = { 0 };
	op_dev_getinfo_args_t devinfo = { 0 };
	op_generate_sign_args_t sign = { 0 };
	op_verify_sign_args_t verify = { 0 };
	op_delete_key_args_t del_args = { 0 };
	hsm_hdl_t sess = 0, ks = 0, km = 0;
	uint32_t key_id = 0, attest_key_id = 0;
	uint8_t pub[ECC_NIST_256_PUBKEY_SZ] = { 0 };
	uint8_t cert[ATTEST_CERT_MAX] = { 0 };
	uint8_t msg[32];
	uint8_t sig[ECC_NIST_256_SIG_SZ] = { 0 };
	int pub_len;
	hsm_err_t err;

	memset(msg, 0xA5, sizeof(msg));

	sess_args.mu_type = HSM1;
	err = hsm_open_session(&sess_args, &sess);

	DUAL_STEP(res, "hsm_open_session", err == HSM_NO_ERROR, err);
	dual_print("hsm_open_session", "session handle : 0x%x\n", sess);
	DUAL_VERDICT("hsm_open_session", err == HSM_NO_ERROR);

	if (err != HSM_NO_ERROR) {
		DUAL_SKIP(res, "get_soc_lf_str(hsm_)");
		DUAL_SKIP(res, "hsm_get_info");
		DUAL_SKIP(res, "hsm_dev_getinfo");
		DUAL_SKIP(res, "hsm_open_key_store_service");
		DUAL_SKIP(res, "hsm_open_key_management_service");
		DUAL_SKIP(res, "hsm_generate_key");
		DUAL_SKIP(res, "hsm_generate_key(attestation key)");
		DUAL_SKIP(res, "hsm_do_pub_key_attest");
		DUAL_SKIP(res, "hsm_do_sign");
		DUAL_SKIP(res, "hsm_verify_sign");
		DUAL_SKIP(res, "hsm_delete_key");
		DUAL_SKIP(res, "hsm_delete_key(attestation key)");
		DUAL_SKIP(res, "hsm_close_key_management_service");
		DUAL_SKIP(res, "hsm_close_key_store_service");
		DUAL_SKIP(res, "hsm_close_session");
		return -1;
	}

	/*
	 * get_soc_lf_str() is exported by both libraries and has a different
	 * definition in each: the lifecycle constants differ between the profiles,
	 * so the same value decodes to a different string. -DSE_DUAL_LIB=hsm_ binds
	 * this call to the HSM copy, and the caller checks the two sides disagree.
	 */
	lf_str = get_soc_lf_str(se_get_chip_lifecycle());
	if (lf_str_out)
		*lf_str_out = lf_str;
	dual_print("get_soc_lf_str", "ELE-HSM lifecycle 0x%x : %s\n",
		   se_get_chip_lifecycle(), lf_str ? lf_str : "(null)");
	lf_ok = lf_str && lf_str[0];
	DUAL_STEP(res, "get_soc_lf_str(hsm_)", lf_ok, 0);
	DUAL_VERDICT("get_soc_lf_str(hsm_)", lf_ok);

	/*
	 * hsm_get_info() and hsm_dev_getinfo() allocate their output buffers and
	 * store the pointers in the argument structure, which the caller frees
	 * (hsm_dev_getinfo.h). Passing a buffer in would simply be overwritten.
	 */
	err = hsm_get_info(sess, &info);
	DUAL_STEP(res, "hsm_get_info", err == HSM_NO_ERROR, err);
	dual_print("hsm_get_info",
		   "monotonic counter : 0x%x life cycle : 0x%x fips mode : 0x%x\n",
		   info.chip_monotonic_counter, info.chip_life_cycle,
		   info.fips_mode);
	if (info.chip_unique_id) {
		dual_print("hsm_get_info", "chip unique id (%u bytes) : ",
			   info.chip_unq_id_sz);
		dual_print_buf(info.chip_unique_id, (int)info.chip_unq_id_sz);
		free(info.chip_unique_id);
	}
	DUAL_VERDICT("hsm_get_info", err == HSM_NO_ERROR);
	if (mono_counter_out)
		*mono_counter_out = info.chip_monotonic_counter;

	err = hsm_dev_getinfo(sess, &devinfo);
	DUAL_STEP(res, "hsm_dev_getinfo", err == HSM_NO_ERROR, err);
	dual_print("hsm_dev_getinfo", "soc id : 0x%x soc rev : 0x%x\n",
		   devinfo.soc_id, devinfo.soc_rev);
	if (devinfo.uid) {
		dual_print("hsm_dev_getinfo", "device uid (%u bytes) : ",
			   devinfo.uid_sz);
		dual_print_buf(devinfo.uid, (int)devinfo.uid_sz);
	}
	DUAL_VERDICT("hsm_dev_getinfo", err == HSM_NO_ERROR);
	free(devinfo.uid);
	free(devinfo.sha_rom_patch);
	free(devinfo.sha_fw);
	free(devinfo.oem_srkh);
	free(devinfo.oem_pqc_srkh);

	ks_args.key_store_identifier = 0xABCD1234u;
	ks_args.authentication_nonce = 0xBEEFCAFEu;
	ks_args.flags = HSM_SVC_KEY_STORE_FLAGS_CREATE;
	err = hsm_open_key_store_service(sess, &ks_args, &ks);
	if (err == HSM_KEY_STORE_CONFLICT) {
		ks_args.flags &= ~HSM_SVC_KEY_STORE_FLAGS_CREATE;
		err = hsm_open_key_store_service(sess, &ks_args, &ks);
	}
	DUAL_STEP(res, "hsm_open_key_store_service", err == HSM_NO_ERROR, err);
	dual_print("hsm_open_key_store_service",
		   "key store id : 0x%x flags : 0x%x handle : 0x%x\n",
		   ks_args.key_store_identifier, ks_args.flags, ks);
	DUAL_VERDICT("hsm_open_key_store_service", err == HSM_NO_ERROR);

	err = hsm_open_key_management_service(ks, &km_args, &km);
	DUAL_STEP(res, "hsm_open_key_management_service", err == HSM_NO_ERROR, err);
	dual_print("hsm_open_key_management_service", "handle : 0x%x\n", km);
	DUAL_VERDICT("hsm_open_key_management_service", err == HSM_NO_ERROR);

	pub_len = hsm_tc_generate_keypair(res, km, "hsm_generate_key", &key_id,
					  pub, (int)sizeof(pub));

	/* signs the attestation certificate below */
	(void)hsm_tc_generate_attest_key(res, km, &attest_key_id);

	(void)hsm_tc_pub_key_attest(res, ks, key_id, attest_key_id, cert,
				    (int)sizeof(cert));

	sign.key_identifier = key_id;
	sign.message = msg;
	sign.message_size = sizeof(msg);
	sign.signature = sig;
	sign.signature_size = sizeof(sig);
	sign.scheme_id = HSM_SIGNATURE_SCHEME_ECDSA_SHA256;
	sign.flags = HSM_OP_GENERATE_SIGN_FLAGS_INPUT_MESSAGE;
	err = hsm_do_sign(ks, &sign);
	if (err == HSM_OUT_TOO_SMALL && sign.exp_signature_size > 0 &&
	    sign.exp_signature_size <= sizeof(sig)) {
		/* firmware reports the size it needs: retry once with it */
		sign.signature_size = sign.exp_signature_size;
		err = hsm_do_sign(ks, &sign);
	}
	DUAL_STEP(res, "hsm_do_sign",
		  err == HSM_NO_ERROR && !dual_buf_is_zero(sig, sizeof(sig)), err);
	dual_print("hsm_do_sign", "key id : 0x%x msg : %u bytes algo : ECDSA_SHA256\n",
		   key_id, sign.message_size);
	dual_print("hsm_do_sign", "signature (%u bytes) : ", sign.signature_size);
	dual_print_buf(sig, (int)sign.signature_size);
	DUAL_VERDICT("hsm_do_sign", err == HSM_NO_ERROR &&
		     !dual_buf_is_zero(sig, sizeof(sig)));

	/* plaintext public key: key_sz and pkey_type are mandatory */
	verify.key = pub;
	verify.key_size = (uint16_t)pub_len;
	verify.key_sz = HSM_KEY_SIZE_ECC_NIST_256;
	verify.pkey_type = HSM_PUBKEY_TYPE_ECC_NIST;
	verify.salt_len = 0;
	verify.message = msg;
	verify.message_size = sizeof(msg);
	verify.signature = sig;
	verify.signature_size = sign.signature_size;
	verify.scheme_id = HSM_SIGNATURE_SCHEME_ECDSA_SHA256;
	verify.flags = HSM_OP_VERIFY_SIGN_FLAGS_INPUT_MESSAGE;
	err = hsm_verify_sign(sess, &verify, &verify.verification_status);
	DUAL_STEP(res, "hsm_verify_sign",
		  err == HSM_NO_ERROR &&
		  verify.verification_status == HSM_VERIFICATION_STATUS_SUCCESS,
		  err);
	dual_print("hsm_verify_sign",
		   "public key : %u bytes status : 0x%x\n",
		   verify.key_size, verify.verification_status);
	DUAL_VERDICT("hsm_verify_sign",
		     err == HSM_NO_ERROR &&
		     verify.verification_status == HSM_VERIFICATION_STATUS_SUCCESS);

	/* delete the test keys */
	if (km && key_id) {
		del_args.key_identifier = key_id;
		del_args.flags = 0;
		err = hsm_delete_key(km, &del_args);
		DUAL_STEP(res, "hsm_delete_key", err == HSM_NO_ERROR, err);
		dual_print("hsm_delete_key", "deleted key id : 0x%x\n", key_id);
		DUAL_VERDICT("hsm_delete_key", err == HSM_NO_ERROR);
	} else {
		DUAL_SKIP(res, "hsm_delete_key");
	}

	if (km && attest_key_id) {
		del_args.key_identifier = attest_key_id;
		del_args.flags = 0;
		err = hsm_delete_key(km, &del_args);
		DUAL_STEP(res, "hsm_delete_key(attestation key)",
			  err == HSM_NO_ERROR, err);
		dual_print("hsm_delete_key", "deleted attestation key id : 0x%x\n",
			   attest_key_id);
		DUAL_VERDICT("hsm_delete_key(attestation key)",
			     err == HSM_NO_ERROR);
	} else {
		DUAL_SKIP(res, "hsm_delete_key(attestation key)");
	}

	if (km) {
		err = hsm_close_key_management_service(km);
		DUAL_STEP(res, "hsm_close_key_management_service",
			  err == HSM_NO_ERROR, err);
		DUAL_VERDICT("hsm_close_key_management_service",
			     err == HSM_NO_ERROR);
	} else {
		DUAL_SKIP(res, "hsm_close_key_management_service");
	}

	if (ks) {
		err = hsm_close_key_store_service(ks);
		DUAL_STEP(res, "hsm_close_key_store_service", err == HSM_NO_ERROR,
			  err);
		DUAL_VERDICT("hsm_close_key_store_service", err == HSM_NO_ERROR);
	} else {
		DUAL_SKIP(res, "hsm_close_key_store_service");
	}

	err = hsm_close_session(sess);
	DUAL_STEP(res, "hsm_close_session", err == HSM_NO_ERROR, err);
	DUAL_VERDICT("hsm_close_session", err == HSM_NO_ERROR);

	return pub_len;
}
