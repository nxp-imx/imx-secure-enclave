// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2019-2026 NXP
 */

#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "test_common.h"
#include "hsm_api.h"
#include "test_importkey.h"

#ifdef PSA_COMPLIANT
#include "mbedtls_test.h"
#endif

#define HSM_TEST_SESSIONS	2
#define REGULAR_KEY_STORE_ID		0xABCD
#define REGULAR_KEY_STORE_NOUNCE	0x1234
#define SHARED_KEY_STORE_ID		0xCDEF
#define SHARED_KEY_STORE_NOUNCE		0x5678

open_se_lib_serv_args_t se_lib_serv_args = {0};
open_session_args_t open_session_args[HSM_TEST_SESSIONS] = {0};
open_svc_key_store_args_t key_store_args[HSM_TEST_SESSIONS] = {0};
se_lib_hdl_t se_lib_serv_hdl;
hsm_hdl_t hsm_session_hdl;
hsm_hdl_t key_store_hdl;
int cmdline_arg;
uint8_t rsa_tcase_status;

/* input  Qx||lsb_Qy */
static uint8_t ECC_P256_Qx[32+1] =
{ 0xCE, 0x4D, 0xCF, 0xA7, 0x38, 0x4C, 0x83, 0x44, 0x3A, 0xCE, 0x0F, 0xB8, 0x2C, 0x4A, 0xC1, 0xAD,
  0xFA, 0x10, 0x0A, 0x9B, 0x2C, 0x7B, 0xF0, 0x9F, 0x09, 0x3F, 0x8B, 0x6D, 0x08, 0x4E, 0x50, 0xC2, 0x01};

static uint8_t ECC_BRAINPOOL_R1_256_Qx[32+1] =
{ 0x7D, 0x91, 0x41, 0xD7, 0x4A, 0xCB, 0x3F, 0xD8, 0x65, 0xF0, 0xB4, 0xE2, 0x92, 0x16, 0x67, 0x37,
  0x96, 0x04, 0xAB, 0xE6, 0x6E, 0x25, 0x5A, 0x37, 0x71, 0x63, 0x99, 0xE4, 0x5A, 0x51, 0xB9, 0xCB, 0x01};

static uint8_t ECC_P384_Qx[48+1] =
{ 0xCB, 0x90, 0x8B, 0x1F, 0xD5, 0x16, 0xA5, 0x7B, 0x8E, 0xE1, 0xE1, 0x43, 0x83, 0x57, 0x9B, 0x33,
  0xCB, 0x15, 0x4F, 0xEC, 0xE2, 0x0C, 0x50, 0x35, 0xE2, 0xB3, 0x76, 0x51, 0x95, 0xD1, 0x95, 0x1D,
  0x75, 0xBD, 0x78, 0xFB, 0x23, 0xE0, 0x0F, 0xEF, 0x37, 0xD7, 0xD0, 0x64, 0xFD, 0x9A, 0xF1, 0x44,0x01 };

/* ECIES test vectors */
static uint8_t ecies_input[16] = {0x91, 0x69, 0x15, 0x5B, 0x08, 0xB0, 0x76, 0x74,
                            0xCB, 0xAD, 0xF7, 0x5F, 0xB4, 0x6A, 0x7B, 0x0D};

static uint8_t ecies_p1[32] = {0xA6, 0xB7, 0xB5, 0x25, 0x54, 0xB4, 0x20, 0x3F,
                               0x7E, 0x3A, 0xCF, 0xDB, 0x3A, 0x3E, 0xD8, 0x67,
                               0x4E, 0xE0, 0x86, 0xCE, 0x59, 0x06, 0xA7, 0xCA,
                               0xC2, 0xF8, 0xA3, 0x98, 0x30, 0x6D, 0x3B, 0xE9 };

static uint8_t ecies_pubk[2*32] = {
    0x1c, 0xcb, 0xe9, 0x1c, 0x07, 0x5f, 0xc7, 0xf4, 0xf0, 0x33, 0xbf, 0xa2, 0x48, 0xdb, 0x8f, 0xcc,
    0xd3, 0x56, 0x5d, 0xe9, 0x4b, 0xbf, 0xb1, 0x2f, 0x3c, 0x59, 0xff, 0x46, 0xc2, 0x71, 0xbf, 0x83,
    0xce, 0x40, 0x14, 0xc6, 0x88, 0x11, 0xf9, 0xa2, 0x1a, 0x1f, 0xdb, 0x2c, 0x0e, 0x61, 0x13, 0xe0,
    0x6d, 0xb7, 0xca, 0x93, 0xb7, 0x40, 0x4e, 0x78, 0xdc, 0x7c, 0xcd, 0x5c, 0xa8, 0x9a, 0x4c, 0xa9
};

#ifndef PSA_COMPLIANT
static void public_key_test(hsm_hdl_t hsm_session_hdl)
{
    op_pub_key_rec_args_t hsm_op_pub_key_rec_args;
    op_pub_key_dec_args_t hsm_op_pub_key_dec_args;
    uint8_t out[64];
    uint8_t out_384[96];
    uint32_t i;
    hsm_err_t err;

    /* P256 */
    hsm_op_pub_key_dec_args.key = ECC_P256_Qx;
    hsm_op_pub_key_dec_args.out_key = out;
    hsm_op_pub_key_dec_args.key_size = 33;
    hsm_op_pub_key_dec_args.out_key_size = 2*32;
#ifndef PSA_COMPLIANT
    hsm_op_pub_key_dec_args.key_type = HSM_KEY_TYPE_ECDSA_NIST_P256;
#endif
    hsm_op_pub_key_dec_args.flags = 0u;

    err = hsm_pub_key_decompression(hsm_session_hdl, &hsm_op_pub_key_dec_args);

    printf("hsm_pub_key_decompression ret:0x%x\n", err);
#ifdef DEBUG
    printf("output:\n");
    for (i=0; i<64; i++) {
        printf("0x%x ", out[i]);
        if (i%8 == 7) {
            printf("\n");
        }
    }
#endif

#ifndef PSA_COMPLIANT
    /* Brainpool R1 256 */
    hsm_op_pub_key_dec_args.key = ECC_BRAINPOOL_R1_256_Qx;
    hsm_op_pub_key_dec_args.out_key = out;
    hsm_op_pub_key_dec_args.key_size = 33;
    hsm_op_pub_key_dec_args.out_key_size = 2*32;
    hsm_op_pub_key_dec_args.key_type = HSM_KEY_TYPE_ECDSA_BRAINPOOL_R1_256;
    hsm_op_pub_key_dec_args.flags = 0u;

    err = hsm_pub_key_decompression(hsm_session_hdl, &hsm_op_pub_key_dec_args);

    printf("hsm_pub_key_decompression ret:0x%x\n", err);
#ifdef DEBUG
    printf("output:\n");
    for (i=0; i<64; i++) {
        printf("0x%x ", out[i]);
        if (i%8 == 7) {
            printf("\n");
        }
    }
#endif
#endif

    /* P384 */
    hsm_op_pub_key_dec_args.key = ECC_P384_Qx;
    hsm_op_pub_key_dec_args.out_key = out_384;
    hsm_op_pub_key_dec_args.key_size = 49;
    hsm_op_pub_key_dec_args.out_key_size = 96;
#ifndef PSA_COMPLIANT
    hsm_op_pub_key_dec_args.key_type = HSM_KEY_TYPE_ECDSA_NIST_P384;
#endif
    hsm_op_pub_key_dec_args.flags = 0u;

    err = hsm_pub_key_decompression(hsm_session_hdl, &hsm_op_pub_key_dec_args);

    printf("hsm_pub_key_decompression ret:0x%x\n", err);
#ifdef DEBUG
    printf("output:\n");
    for (i=0; i<96; i++) {
        printf("0x%x ", out_384[i]);
        if (i%8 == 7) {
            printf("\n");
        }
    }
#endif
}

static void ecies_tests(hsm_hdl_t hsm_session_hdl)
{
    op_ecies_enc_args_t op_ecies_enc_args;
    op_ecies_dec_args_t op_ecies_dec_args;
    uint8_t out[3*32]; //VCT
    uint8_t key_plain[16];
    hsm_err_t err;

    op_ecies_enc_args.input = ecies_input;
    op_ecies_enc_args.pub_key = ecies_pubk;
    op_ecies_enc_args.p1 = ecies_p1;
    op_ecies_enc_args.p2 = NULL;
    op_ecies_enc_args.output = out;
    op_ecies_enc_args.input_size = 16;
    op_ecies_enc_args.p1_size = 32;
    op_ecies_enc_args.p2_size = 0;
    op_ecies_enc_args.pub_key_size = 2*32;
    op_ecies_enc_args.mac_size = 16;
    op_ecies_enc_args.out_size = 3*32;
#ifndef PSA_COMPLIANT
    op_ecies_enc_args.key_type = HSM_KEY_TYPE_ECDSA_NIST_P256;
#endif
    op_ecies_enc_args.flags = 0u;

    err = hsm_ecies_encryption(hsm_session_hdl, &op_ecies_enc_args);
    printf("hsm_ecies_encrypt ret:0x%x \n", err);
#if DEBUG
    printf("hsm_ecies_encrypt output:\n");
    for (uint32_t i=0; i<96; i++) {
        printf("0x%x ", out[i]);
        if (i%8 == 7) {
            printf("\n");
        }
    }
#endif

}
#endif

static void hsm_rng_test(hsm_hdl_t sess_hdl, op_get_random_args_t *rng_get_random_args)
{
#ifndef PSA_COMPLIANT
    open_svc_rng_args_t rng_srv_args;
#endif
    hsm_hdl_t rng_serv_hdl;
    int err, i;
    uint8_t rng_out_buff[4096];

    printf("\n---------------------------------------------------\n");
    printf("RNG test\n");
    printf("---------------------------------------------------\n");

#ifndef PSA_COMPLIANT
    rng_srv_args.flags = 0;
    err = hsm_open_rng_service(sess_hdl, &rng_srv_args, &rng_serv_hdl);
    printf("err: 0x%x hsm_open_rng_service hdl: 0x%08x\n", err, rng_serv_hdl);
#endif

    rng_get_random_args->output = rng_out_buff;

    rng_get_random_args->random_size = 3;
#ifdef PSA_COMPLIANT
    err =  hsm_get_random(sess_hdl, rng_get_random_args);
#else
    err =  hsm_get_random(rng_serv_hdl, rng_get_random_args);
#endif
    printf("err: 0x%x hsm_get_random hdl: 0x%08x, rand size=0x%08x\n", err, rng_serv_hdl, rng_get_random_args->random_size);
#ifdef ELE_DEBUG
    for (i = 0; i < rng_get_random_args->random_size; i++)
	    printf("%02x", rng_out_buff[i]);
    printf("\n");
#endif

    rng_get_random_args->random_size = 176;
#ifdef PSA_COMPLIANT
    err =  hsm_get_random(sess_hdl, rng_get_random_args);
#else
    err =  hsm_get_random(rng_serv_hdl, rng_get_random_args);
#endif
    printf("Random Number Successfully fetched: 0x%x hsm_get_random hdl: 0x%08x, rand size=0x%08x\n",
		    err, rng_serv_hdl, rng_get_random_args->random_size);
#ifdef ELE_DEBUG
    for (i = 0; i < rng_get_random_args->random_size; i++)
	    printf("%02x", rng_out_buff[i]);
    printf("\n");
#endif

    rng_get_random_args->random_size = 2050;
#ifdef PSA_COMPLIANT
    err =  hsm_get_random(sess_hdl, rng_get_random_args);
#else
    err =  hsm_get_random(rng_serv_hdl, rng_get_random_args);
#endif
    printf("Random Number Successfully fetched: 0x%x hsm_get_random hdl: 0x%08x, rand size=0x%08x\n",
		    err, rng_serv_hdl, rng_get_random_args->random_size);
#ifdef ELE_DEBUG
    for (i = 0; i < rng_get_random_args->random_size; i++)
	    printf("%02x", rng_out_buff[i]);
    printf("\n");
#endif

    rng_get_random_args->random_size = 4096;
#ifdef PSA_COMPLIANT
    err =  hsm_get_random(sess_hdl, rng_get_random_args);
#else
    err =  hsm_get_random(rng_serv_hdl, rng_get_random_args);
#endif
    printf("Random Number Successfully fetched: 0x%x hsm_get_random hdl: 0x%08x, rand size=0x%08x\n",
		    err, rng_serv_hdl, rng_get_random_args->random_size);
#ifdef ELE_DEBUG
    for (i = 0; i < rng_get_random_args->random_size; i++)
	    printf("%02x", rng_out_buff[i]);
    printf("\n");
#endif

#ifndef PSA_COMPLIANT
    err = hsm_close_rng_service(rng_serv_hdl);
    printf("RNG Service Closed: 0x%x hsm_close_rng_service hdl: 0x%x\n", err, rng_serv_hdl);
#endif

    printf("\n---------------------------------------------------\n");
    printf("RNG test Complete\n");
    printf("---------------------------------------------------\n");

}

#ifdef PSA_COMPLIANT
static void test_perm_key_kgen(hsm_hdl_t key_mgmt_hdl)
{
	hsm_err_t hsmret = HSM_GENERAL_ERROR;
	op_generate_key_args_t key_gen_args = {0};
	op_delete_key_args_t del_args = {0};
	uint32_t key_id = PERM_TEST_KEY_ID;

	memset(&key_gen_args, 0, sizeof(key_gen_args));
	memset(&del_args, 0, sizeof(del_args));

	key_gen_args.key_identifier = &key_id;
	key_gen_args.out_size = 0;
	key_gen_args.key_group = PERM_TEST_KEY_GROUP;
	key_gen_args.flags = HSM_OP_KEY_GENERATION_FLAGS_STRICT_OPERATION;
	key_gen_args.key_lifetime = HSM_SE_KEY_STORAGE_PERS_PERM;
	key_gen_args.key_usage = HSM_KEY_USAGE_ENCRYPT | HSM_KEY_USAGE_DECRYPT;
	key_gen_args.permitted_algo = PERMITTED_ALGO_ALL_CIPHER;
	key_gen_args.bit_key_sz = HSM_KEY_SIZE_AES_256;
	key_gen_args.key_lifecycle = 0;
	key_gen_args.key_type = HSM_KEY_TYPE_AES;
	key_gen_args.out_key = NULL;

	printf("\n--------------------------------------------------------\n");
	printf("Permanent Key Test");
	printf("\n--------------------------------------------------------\n");

	//Generate Permanent Key
	hsmret = hsm_generate_key(key_mgmt_hdl, &key_gen_args);
	printf("hsm_generate_key ret:0x%x\n", hsmret);

	if (hsmret == HSM_ID_CONFLICT) {
		printf("\nKey ID (0x%x) Already Exists.\n", PERM_TEST_KEY_ID);
		key_id = PERM_TEST_KEY_ID;
		//Because In case of failure, Key ID is set 0 at SAB layer.
	}

	//Delete Key #1
	memset(&del_args, 0, sizeof(del_args));
	del_args.key_identifier = key_id;
	del_args.flags = 0;
	hsmret = hsm_delete_key(key_mgmt_hdl, &del_args);
	printf("hsm_delete_key ret:0x%x\n", hsmret);

	//Delete Key #2
	memset(&del_args, 0, sizeof(del_args));
	del_args.key_identifier = key_id;
	del_args.flags = HSM_OP_DEL_KEY_FLAGS_STRICT_OPERATION;
	hsmret = hsm_delete_key(key_mgmt_hdl, &del_args);
	printf("hsm_delete_key (STRICT) ret:0x%x\n", hsmret);

	//Get Key Attributes
	printf("\nGet Key Attributes: (Key ID: 0x%x)\n", key_id);
	key_management(KEYATTR, key_mgmt_hdl, &key_id,
		       PERM_TEST_KEY_GROUP, HSM_KEY_TYPE_AES);

	printf("\n--------------------------------------------------------\n");
	printf("Permanent Key Test End");
	printf("\n--------------------------------------------------------\n");
}
#endif

static void transient_key_tests(hsm_hdl_t sess_hdl,
				hsm_hdl_t key_store_hdl,
				uint32_t key_store_id)
{
	open_svc_key_management_args_t key_mgmt_args;
	hsm_hdl_t key_mgmt_hdl;
	uint8_t pub_key[64];
	uint8_t *pub_key_arg = NULL;
	uint32_t pub_key_sz = 0;
	op_generate_key_args_t key_gen_args;
	uint32_t master_key_id = 0;
#ifndef PSA_COMPLIANT
	op_butt_key_exp_args_t butterfly_gen_args;
	uint32_t butterfly_key_id;
#endif
	uint8_t exp_data[32] = {
		0xA4, 0x3A, 0x19, 0x55, 0x9A, 0xA4, 0x15, 0xE5,
		0xCB, 0xD7, 0x84, 0xEB, 0x44, 0x14, 0xC0, 0x37,
		0x44, 0xC8, 0xFE, 0xF6, 0x15, 0xF6, 0x5E, 0x9B,
		0x63, 0x23, 0x5E, 0x2F, 0xDE, 0x44, 0xA3, 0x8E };
	open_svc_sign_gen_args_t open_sig_gen_args;
	hsm_hdl_t  sig_gen_hdl;
	op_generate_sign_args_t sig_gen_args;
	uint8_t hash_data[32] = {
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F };
#ifdef CONFIG_COMPRESSED_ECC_POINT
#define SIGNATURE_SIZE	65
#else
#define SIGNATURE_SIZE	64
#endif
	uint8_t signature_data[SIGNATURE_SIZE];
	open_svc_sign_ver_args_t open_sig_ver_args;
	hsm_hdl_t sig_ver_hdl;
	op_verify_sign_args_t sig_ver_args;
	hsm_verification_status_t verif_status;
	uint32_t sym_key_id = 0;
	open_svc_cipher_args_t open_cipher_args;
	op_cipher_one_go_args_t cipher_args;
	hsm_hdl_t cipher_hdl;
	uint8_t ciphered_data[32];
	uint8_t deciphered_data[32];
	uint8_t iv_data[16] = {
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F };
	hsm_err_t hsmret;
	uint32_t import_key_id = 0;

	memset(&key_mgmt_args, 0, sizeof(key_mgmt_args));
	memset(pub_key, 0, sizeof(pub_key));
	memset(signature_data, 0, sizeof(signature_data));

	hsmret = hsm_open_key_management_service(
		key_store_hdl, &key_mgmt_args, &key_mgmt_hdl);
	printf("hsm_open_key_management_service ret:0x%x\n", hsmret);

#ifdef PSA_COMPLIANT
	// Generate Key (plaintext) test
	test_generate_key(key_mgmt_hdl);

	//Data Storage (Encrypted and Signed)
	enc_data_storage_test(key_mgmt_hdl, key_store_hdl);

	//Permanent Key Test
	test_perm_key_kgen(key_mgmt_hdl);
#endif

	memset(&key_gen_args, 0, sizeof(key_gen_args));

	if (cmdline_arg == 0) {
		key_gen_args.key_identifier = &master_key_id;
		key_gen_args.out_size = sizeof(pub_key);
		key_gen_args.key_group = 2;
#ifdef PSA_COMPLIANT
		key_gen_args.key_lifetime = HSM_SE_KEY_STORAGE_PERSISTENT;
		key_gen_args.key_usage = HSM_KEY_USAGE_SIGN_HASH
			| HSM_KEY_USAGE_VERIFY_HASH;
		key_gen_args.permitted_algo = PERMITTED_ALGO_ECDSA_SHA256;
		key_gen_args.flags = HSM_OP_KEY_GENERATION_FLAGS_STRICT_OPERATION;
		key_gen_args.key_type = HSM_KEY_TYPE_ECC_NIST;
		key_gen_args.bit_key_sz = HSM_KEY_SIZE_ECC_NIST_256;
		key_gen_args.key_lifecycle = 0;
#else
		key_gen_args.flags = HSM_OP_KEY_GENERATION_FLAGS_CREATE;
		key_gen_args.key_info = HSM_KEY_INFO_TRANSIENT | HSM_KEY_INFO_MASTER;
		key_gen_args.key_type = HSM_KEY_TYPE_ECDSA_NIST_P256;
#endif
		key_gen_args.out_key = pub_key;
		hsmret = hsm_generate_key(key_mgmt_hdl, &key_gen_args);
		printf("hsm_generate_key ret:0x%x\n", hsmret);

		printf("\nPersistent key created, Key ID (HEX): 0x%x  (DEC): %u\n",
				master_key_id, master_key_id);

	} else {
		master_key_id = cmdline_arg;
		printf("\nPersistent key Used, Key ID (HEX): 0x%x  (DEC): %u\n",
				master_key_id, master_key_id);

		pub_key_arg = pub_key;
		pub_key_sz = sizeof(pub_key);
	}

	pub_key_arg = pub_key;
	pub_key_sz = sizeof(pub_key);

	hsmret = do_key_recovery_test(key_store_hdl, key_mgmt_hdl, master_key_id,
						pub_key_arg, pub_key_sz);
	if (hsmret)
		printf("Error[0x%x]: PUB KEY RECOVERY test failed.\n\n", hsmret);

#ifndef PSA_COMPLIANT
	memset(&butterfly_gen_args, 0, sizeof(butterfly_gen_args));
	butterfly_gen_args.key_identifier = master_key_id;
	butterfly_gen_args.expansion_function_value = exp_data;
	butterfly_gen_args.hash_value = NULL;
	butterfly_gen_args.pr_reconstruction_value = NULL;
	butterfly_gen_args.expansion_function_value_size = sizeof(exp_data);
	butterfly_gen_args.hash_value_size = 0;
	butterfly_gen_args.pr_reconstruction_value_size = 0;
	butterfly_gen_args.flags = HSM_OP_BUTTERFLY_KEY_FLAGS_CREATE |
				HSM_OP_BUTTERFLY_KEY_FLAGS_EXPLICIT_CERTIF;
	butterfly_gen_args.dest_key_identifier = &butterfly_key_id;
	butterfly_gen_args.output = pub_key;
	butterfly_gen_args.output_size = sizeof(pub_key);
	butterfly_gen_args.key_type = HSM_KEY_TYPE_ECDSA_NIST_P256;
	butterfly_gen_args.key_group = 101;
	butterfly_gen_args.key_info = HSM_KEY_INFO_TRANSIENT;
	hsmret = hsm_butterfly_key_expansion(key_mgmt_hdl, &butterfly_gen_args);
	printf("hsm_butterfly_key_expansion ret:0x%x\n", hsmret);
#endif

#ifdef SECONDARY_API_SUPPORTED
	printf("-----------------------------------------------------\n");
	printf("Secondary API Test: HSM_DO_SIGN then HSM_VERIFY_SIGN.\n");
	printf("-----------------------------------------------------\n");

#ifdef PSA_COMPLIANT
	printf("HSM_KEY_SIZE_ECC_NIST_256 & HSM_SIGNATURE_SCHEME_ECDSA_SHA256:");
#endif
	hsmret = hsm_sign_verify_tests(sess_hdl, key_store_hdl,
				       master_key_id,
#ifdef PSA_COMPLIANT
				       HSM_SIGNATURE_SCHEME_ECDSA_SHA256,
				       0,
				       HSM_PUBKEY_TYPE_ECC_NIST,
				       HSM_KEY_SIZE_ECC_NIST_256,
				       NULL, 0, NULL, 0,
#else
				       HSM_SIGNATURE_SCHEME_ECDSA_NIST_P256_SHA_256,
#endif
				       signature_data, sizeof(signature_data),
				       hash_data, sizeof(hash_data),
#ifdef PSA_COMPLIANT
				       NULL, 0,
#endif
				       pub_key, sizeof(pub_key),
				       TEST_INPUT_DIGEST);
	if (hsmret == HSM_NO_ERROR)
		printf("\nResult ---> SUCCESS\n");
	else
		printf("\nResult ---> FAILURE\n");

	if (se_get_soc_id() == SOC_IMX93 || se_get_soc_id() == SOC_IMX91 ||
	    (se_get_soc_id() == SOC_IMX95 && se_get_soc_rev() >= SOC_REV_B0) ||
	    ((se_get_soc_id() & SOC_MASK_IMX94) == SOC_IMX94 &&
	      se_get_soc_rev() >= SOC_REV_A1) || se_get_soc_id() == SOC_IMX952 ||
	    se_get_soc_id() == SOC_IMX937)
		hsm_sign_verify_eddsa_tests(sess_hdl, key_store_hdl, key_mgmt_hdl);

	printf("-----------------------------------------------------\n");

#ifdef PSA_COMPLIANT
	hsm_sign_verify_plaintext_tests(sess_hdl, key_store_hdl, key_mgmt_hdl);

	if ((se_get_soc_id() == SOC_IMX95 && se_get_soc_rev() > SOC_REV_B0) ||
	    ((se_get_soc_id() & SOC_MASK_IMX94) == SOC_IMX94 &&
	      se_get_soc_rev() >= SOC_REV_A1) || se_get_soc_id() == SOC_IMX952 ||
	    se_get_soc_id() == SOC_IMX937) {
		hsm_sign_verify_sm2_tests(sess_hdl, key_store_hdl, key_mgmt_hdl);
		hsm_sign_verify_ml_dsa_tests(sess_hdl, key_store_hdl, key_mgmt_hdl);
	}
	printf("-----------------------------------------------------\n");
#endif
#else
	memset(&open_sig_gen_args, 0, sizeof(open_sig_gen_args));
	hsmret = hsm_open_signature_generation_service(key_store_hdl,
						       &open_sig_gen_args,
						       &sig_gen_hdl);
	printf("hsm_open_signature_generation_service ret:0x%x\n", hsmret);

	memset(&sig_gen_args, 0, sizeof(sig_gen_args));
#ifndef PSA_COMPLIANT
	sig_gen_args.key_identifier = butterfly_key_id;
#else
	sig_gen_args.key_identifier = master_key_id;
#endif
#ifdef PSA_COMPLIANT
	sig_gen_args.salt_len = 0;
	sig_gen_args.scheme_id = HSM_SIGNATURE_SCHEME_ECDSA_SHA256;
#else
	sig_gen_args.scheme_id = HSM_SIGNATURE_SCHEME_ECDSA_NIST_P256_SHA_256;
#endif
	sig_gen_args.message = hash_data;
	sig_gen_args.signature = signature_data;
	sig_gen_args.message_size = sizeof(hash_data);
	sig_gen_args.signature_size = sizeof(signature_data);
	sig_gen_args.flags = HSM_OP_GENERATE_SIGN_FLAGS_INPUT_DIGEST;
	hsmret = hsm_generate_signature(sig_gen_hdl, &sig_gen_args);
	printf("hsm_generate_signature ret:0x%x\n", hsmret);

	hsmret = hsm_close_signature_generation_service(sig_gen_hdl);
	printf("hsm_close_signature_generation_service ret:0x%x\n", hsmret);

	memset(&open_sig_ver_args, 0, sizeof(open_sig_ver_args));
	hsmret = hsm_open_signature_verification_service(sess_hdl,
					&open_sig_ver_args, &sig_ver_hdl);
	printf("hsm_open_signature_verification_service ret:0x%x\n", hsmret);

	memset(&sig_ver_args, 0, sizeof(sig_ver_args));
	sig_ver_args.key = pub_key;
	sig_ver_args.message = hash_data;
	sig_ver_args.signature = signature_data;
	sig_ver_args.key_size = sizeof(pub_key);
	sig_ver_args.signature_size = sizeof(signature_data);
	sig_ver_args.message_size = sizeof(hash_data);
#ifdef PSA_COMPLIANT
	sig_ver_args.salt_len = 0;
	sig_ver_args.pkey_type = HSM_PUBKEY_TYPE_ECC_NIST;
	sig_ver_args.key_sz = HSM_KEY_SIZE_ECC_NIST_256;
	sig_ver_args.scheme_id = HSM_SIGNATURE_SCHEME_ECDSA_SHA256;
#else
	sig_ver_args.scheme_id = HSM_SIGNATURE_SCHEME_ECDSA_NIST_P256_SHA_256;
#endif
	sig_ver_args.flags = HSM_OP_VERIFY_SIGN_FLAGS_INPUT_DIGEST;
	hsmret = hsm_verify_signature (sig_ver_hdl, &sig_ver_args,
							&verif_status);
	printf("hsm_verify_signature ret:0x%x\n", hsmret);
	if (verif_status == HSM_VERIFICATION_STATUS_SUCCESS)
		printf("Verification PASS\n");
	else
		printf("Verification FAIL, status:0x%x\n", verif_status);

	hsmret = hsm_close_signature_verification_service(sig_ver_hdl);
	printf("hsm_close_signature_verification_service ret:0x%x\n", hsmret);

#ifndef PSA_COMPLIANT
	key_management(DELETE,
		       key_mgmt_hdl,
		       &butterfly_key_id,
		       101,
		       HSM_KEY_TYPE_ECDSA_NIST_P256);

	key_management(DELETE,
		       key_mgmt_hdl,
		       &master_key_id,
		       02,
		       HSM_KEY_TYPE_ECDSA_NIST_P256);
#else
	key_management(DELETE,
		       key_mgmt_hdl,
		       &master_key_id,
		       02,
		       HSM_KEY_TYPE_ECC_NIST);
#endif
#endif

	memset(&key_gen_args, 0, sizeof(key_gen_args));
	key_gen_args.key_identifier = &sym_key_id;
	key_gen_args.out_size = 0;
	key_gen_args.key_group = 50;
#ifndef PSA_COMPLIANT
	key_gen_args.flags = HSM_OP_KEY_GENERATION_FLAGS_CREATE;
	key_gen_args.key_type = HSM_KEY_TYPE_AES_256;
	key_gen_args.key_info = HSM_KEY_INFO_TRANSIENT;
#else
	key_gen_args.key_type = HSM_KEY_TYPE_AES;
	key_gen_args.bit_key_sz = HSM_KEY_SIZE_AES_256;
	key_gen_args.key_lifetime = HSM_SE_KEY_STORAGE_VOLATILE;
	key_gen_args.key_usage = HSM_KEY_USAGE_ENCRYPT | HSM_KEY_USAGE_DECRYPT;
	key_gen_args.permitted_algo = PERMITTED_ALGO_ALL_CIPHER;
	key_gen_args.key_lifecycle = 0;
#endif
	key_gen_args.out_key = NULL;
	hsmret = hsm_generate_key(key_mgmt_hdl, &key_gen_args);
	printf("hsm_generate_key ret:0x%x\n", hsmret);

#ifdef SECONDARY_API_SUPPORTED
	hsm_mac_plainkey_test(key_store_hdl, key_mgmt_hdl);

	if (se_get_soc_id() == SOC_IMX95 ||
	    (se_get_soc_id() & SOC_MASK_IMX94) == SOC_IMX94 ||
	    se_get_soc_id() == SOC_IMX937 ||
	    se_get_soc_id() == SOC_IMX952)
		hsm_mac_stream_test(key_store_hdl, key_mgmt_hdl,
				    PERMITTED_ALGO_CMAC,
				    HSM_KEY_TYPE_AES,
				    HSM_KEY_SIZE_AES_256,
				    "KEY_AES_256 ALGO_CMAC");

	if ((se_get_soc_id() & SOC_MASK_IMX94) == SOC_IMX94 ||
	    se_get_soc_id() == SOC_IMX937 ||
	    se_get_soc_id() == SOC_IMX952)
		hsm_mac_stream_test(key_store_hdl, key_mgmt_hdl,
				    PERMITTED_ALGO_CMAC,
				    HSM_KEY_TYPE_SM4,
				    HSM_KEY_SIZE_SM4_128,
				    "KEY_SM4_128 ALGO_CMAC");

	// functional test hsm_mac_test() to verify MAC Secondary API
	hsmret = hsm_mac_test(key_store_hdl, key_mgmt_hdl);
#else
	hsmret = do_mac_test(key_store_hdl, key_mgmt_hdl);
#endif
	if (hsmret)
		printf("Error[0x%x]: MAC test Failed.\n", hsmret);

#ifdef SECONDARY_API_SUPPORTED
	hsmret = do_cipher_test(key_store_hdl, key_mgmt_hdl);
	if (hsmret)
		printf("Error[0x%x]: CIPHER test Failed.\n", hsmret);
#else
	memset(&open_cipher_args, 0, sizeof(open_cipher_args));
	hsmret = hsm_open_cipher_service (key_store_hdl, &open_cipher_args,
						&cipher_hdl);
	printf("hsm_open_cipher_service ret:0x%x\n", hsmret);

	memset(&cipher_args, 0, sizeof(cipher_args));
	cipher_args.key_identifier = sym_key_id;
	cipher_args.iv = iv_data;
	cipher_args.iv_size = sizeof(iv_data);
#ifdef PSA_COMPLIANT
	cipher_args.cipher_algo = HSM_CIPHER_ONE_GO_ALGO_CBC;
#else
	cipher_args.cipher_algo = HSM_CIPHER_ONE_GO_ALGO_AES_CBC;
#endif
	cipher_args.flags = HSM_CIPHER_ONE_GO_FLAGS_ENCRYPT;
	cipher_args.input = hash_data;
	cipher_args.output = ciphered_data;
	cipher_args.input_size = sizeof(hash_data);
	cipher_args.output_size = sizeof(ciphered_data);
	hsmret = hsm_cipher_one_go(cipher_hdl, &cipher_args);
	printf("hsm_cipher_one_go ret:0x%x\n", hsmret);

	memset(&deciphered_data, 0, sizeof(deciphered_data));
	memset(&cipher_args, 0, sizeof(cipher_args));
	cipher_args.key_identifier = sym_key_id;
	cipher_args.iv = iv_data;
	cipher_args.iv_size = sizeof(iv_data);
#ifdef PSA_COMPLIANT
	cipher_args.cipher_algo = HSM_CIPHER_ONE_GO_ALGO_CBC;
#else
	cipher_args.cipher_algo = HSM_CIPHER_ONE_GO_ALGO_AES_CBC;
#endif
	cipher_args.flags = HSM_CIPHER_ONE_GO_FLAGS_DECRYPT;
	cipher_args.input = ciphered_data;
	cipher_args.output = deciphered_data;
	cipher_args.input_size = sizeof(ciphered_data);
	cipher_args.output_size = sizeof(deciphered_data);
	hsmret = hsm_cipher_one_go(cipher_hdl, &cipher_args);
	printf("hsm_cipher_one_go ret:0x%x\n", hsmret);
	if (memcmp(hash_data, deciphered_data, sizeof(hash_data)) == 0)
		printf("Decrypted data matches encrypted data [PASS]\n");
	else
		printf("Decrypted data doesn't match encrypted data [FAIL]\n");

	hsmret = hsm_close_cipher_service (cipher_hdl);
	printf("hsm_close_cipher_service ret:0x%x\n", hsmret);

#endif

	auth_enc_test(key_store_hdl, key_mgmt_hdl);

#ifdef PSA_COMPLIANT
	key_management(KEYATTR, key_mgmt_hdl, &sym_key_id, 50, HSM_KEY_TYPE_AES);
	key_management(DELETE, key_mgmt_hdl, &sym_key_id, 50, HSM_KEY_TYPE_AES);
#else
	key_management(DELETE, key_mgmt_hdl, &sym_key_id, 50, HSM_KEY_TYPE_AES_256);
#endif

#ifdef PSA_COMPLIANT
	if (get_signed_tests_en_status() && se_get_soc_id() == SOC_IMX8ULP) {
		printf("----------------------------------------------------------\n");
		printf("Import Key Test\n");
		printf("----------------------------------------------------------\n");
		printf("\n----------------------- EL2GO --------------------------\n");
		import_key_id = test_key_import(key_mgmt_hdl,
						key_store_hdl,
						HSM_OP_IMPORT_KEY_INPUT_E2GO_TLV);
		if (import_key_id)
			key_management(KEYATTR,
				       key_mgmt_hdl,
				       &import_key_id,
				       0,
				       HSM_KEY_TYPE_AES);
		printf("----------------------------------------------------------\n");

		printf("\n------------------------ ELE ---------------------------\n");
		import_key_id = test_key_import(key_mgmt_hdl,
						key_store_hdl,
						HSM_OP_IMPORT_KEY_INPUT_ELE_TLV);
		if (import_key_id)
			key_management(KEYATTR,
				       key_mgmt_hdl,
				       &import_key_id,
				       0,
				       HSM_KEY_TYPE_AES);
		printf("----------------------------------------------------------\n");
		printf("----------------------------------------------------------\n");
	}

	//Key Exchange API tests
	if (get_signed_tests_en_status() && se_get_soc_id() != SOC_IMX95)
		key_exchange_test(sess_hdl, key_store_hdl, key_mgmt_hdl, key_store_id);

#if SUPPORT_KEY_EXCHANGE_HKDF
	if (get_signed_tests_en_status() &&
	    (se_get_soc_id() == SOC_IMX91 || se_get_soc_id() == SOC_IMX93))
		key_exchange_nxp_prod_key_test(key_mgmt_hdl, key_store_id);
#endif

	if (se_get_soc_id() == SOC_IMX93 || se_get_soc_id() == SOC_IMX91 ||
	    (se_get_soc_id() == SOC_IMX95 && se_get_soc_rev() >= SOC_REV_B0) ||
	    ((se_get_soc_id() & SOC_MASK_IMX94) == SOC_IMX94 &&
	      se_get_soc_rev() >= SOC_REV_A1) || se_get_soc_id() == SOC_IMX952 ||
	    se_get_soc_id() == SOC_IMX937) {
		key_exchange_test_tls1_3(key_mgmt_hdl, key_store_id);
#if SUPPORT_KEY_EXCHANGE_HKDF
		key_exchange_test_hkdf_expand(key_mgmt_hdl, key_store_id);
		key_exchange_test_hkdf_full(key_store_hdl, key_mgmt_hdl, key_store_id);
#endif
		key_exchange_test_tls1_2(key_store_hdl, key_mgmt_hdl, key_store_id);
	}

	if (((se_get_soc_id() & SOC_MASK_IMX94) == SOC_IMX94 &&
	     se_get_soc_rev() >= SOC_REV_A1) ||
	     se_get_soc_id() == SOC_IMX952 ||
	     se_get_soc_id() == SOC_IMX937) {
		test_key_agreement(key_mgmt_hdl, key_store_id);
		test_key_derivation(key_mgmt_hdl, key_store_id);
	}

	//Public Key Attestation
	pub_key_attest_test(key_store_hdl, key_mgmt_hdl);
#else
	if (se_get_soc_id() == SOC_IMX8DXL)
		key_exchange_test(sess_hdl, key_store_hdl, key_mgmt_hdl, key_store_id);
#endif
	hsmret = hsm_close_key_management_service(key_mgmt_hdl);
	printf("hsm_close_key_management_service ret:0x%x\n", hsmret);
}

se_lib_hdl_t get_se_lib_serv_hdl(void)
{
	return se_lib_serv_hdl;
}

hsm_hdl_t get_hsm_session_hdl(void)
{
	return hsm_session_hdl;
}

hsm_hdl_t get_key_store_hdl(void)
{
	return key_store_hdl;
}

int get_cmdline_arg(void)
{
	return cmdline_arg;
}

uint8_t get_rsa_tcase_status(void)
{
	return rsa_tcase_status;
}

void hsm_test_sig_handler(int ht_signo, siginfo_t *ht_siginfo, void *ht_sigctx)
{
	hsm_close_key_store_service(key_store_hdl);
	hsm_close_session(hsm_session_hdl);
	se_lib_close_service(se_lib_serv_hdl);

	exit(EXIT_SUCCESS);
}

void ele_hsm_test_usage(void)
{
	printf("ele_hsm_test usage: ele_hsm_test [options]\n");
	printf("Options:\n");
	printf("-i or --info: show Global Info only\n");
	printf("--rsa: enable RSA test vectors\n");
	printf("<test_vector_path> <persistent key identifier>\n");
	printf("\t<test_vector_path>:- Path of the test vector file ");
	printf("to run tests of this single file\n");
	printf("\t<persistent key identifier>:-\n");
	printf("\t\t(default value, 0): Persistent key is ");
	printf("created & used in functional tests\n");
	printf("\t\tNon-zero value: Previously created ");
	printf("persistent key used with provided argument value being the ");
	printf("key identifier.\n");
}

int execute_hsm_tests(uint32_t key_store_id)
{
	op_get_random_args_t rng_get_random_args = {0};
	hsm_err_t err = 0;
#ifdef PSA_COMPLIANT
	uint8_t ret;
#endif

	/* If Data storage test is ran first, it will work
	 * successfully even for 300 bytes.
	 * Passing 0 means using the sizeof data array i.e., 300.
	 */
	data_storage_test(key_store_hdl, 0);

#ifndef SECONDARY_API_SUPPORTED
	hsm_rng_test(hsm_session_hdl, &rng_get_random_args);
#else
	err = do_rng_test(hsm_session_hdl);
	if (err)
		printf("Error[0x%x]: RNG test Failed.\n", err);
#endif
#ifdef PSA_COMPLIANT
	if ((se_get_soc_id() == SOC_IMX95 && se_get_soc_rev() > SOC_REV_B0) ||
	    ((se_get_soc_id() & SOC_MASK_IMX94) == SOC_IMX94 &&
	      se_get_soc_rev() >= SOC_REV_A1) || se_get_soc_id() == SOC_IMX952 ||
	    se_get_soc_id() == SOC_IMX937) {
		ret = test_inject_entropy(hsm_session_hdl);
		if (ret != TEST_SUCCESS)
			printf("Error[0x%x]: Inject Entropy test Failed.\n", ret);
	}
#endif
#ifndef PSA_COMPLIANT
	public_key_test(hsm_session_hdl);

	ecies_tests(hsm_session_hdl);
#endif
#ifdef SECONDARY_API_SUPPORTED
	err = do_hash_test(hsm_session_hdl);
	if (err)
		printf("Error[0x%x]: HASH test Failed.\n", err);
#else
#ifndef PSA_COMPLIANT
	hash_test(hsm_session_hdl);
#endif
#endif

#ifdef PSA_COMPLIANT
	err = do_hash_stream_test(hsm_session_hdl);
	if (err)
		printf("Error[0x%x]: HASH init() update final() test Failed.\n", err);
#endif
	transient_key_tests(hsm_session_hdl, key_store_hdl, key_store_id);

#ifdef PSA_COMPLIANT
	if (se_get_soc_id() == SOC_IMX95 && se_get_soc_rev() < SOC_REV_B0) {
		gc_akey_gen_test(hsm_session_hdl);
		gc_acrypto_test(hsm_session_hdl);
		gc_aead_test(hsm_session_hdl);
	}

	if ((se_get_soc_id() == SOC_IMX95 && se_get_soc_rev() < SOC_REV_B0) ||
	    se_get_soc_id() == SOC_IMX8ULP)
		gc_cipher_test(hsm_session_hdl);

	/**
	 * Test the Data DELETE operation on the data stored, with previous
	 * tests of Data Storage and Encrypted Data Storage
	 */
	data_storage_delete_test(key_store_hdl);

	/* MbedTLS tests */
	mbedtls_hkdf_test();
	mbedtls_tls1_3_tests();

	if (!((se_get_soc_id() & SOC_MASK_IMX94) == SOC_IMX94 &&
	      se_get_soc_rev() < SOC_REV_A1) && se_get_soc_id() != SOC_IMX8ULP)
		test_asymmetric_crypto(hsm_session_hdl, key_store_hdl);

#endif
	return err;
}

/* Test entry function. */
int main(int argc, char *argv[])
{
	struct sigaction hsm_test_sigact = {0};
	open_svc_key_store_args_t hsm_key_store_args = {0};
	int i = 0;
	hsm_err_t err;
#ifdef PSA_COMPLIANT
	hsm_storage_status_t storage_status;
	uint8_t ret;

	err = hsm_get_storage_status(0x0, HSM1, &storage_status);
	if (err == HSM_NO_ERROR)
		print_hsm_storage_status(storage_status);
#endif

	if (argc == 2 && (strcmp("--help", argv[1]) == 0 || strcmp("-h", argv[1]) == 0)) {
		ele_hsm_test_usage();
		return 0;
	}

	if (argc == 2 && (strcmp("--rsa", argv[1]) == 0))
		rsa_tcase_status = RSA_TCASE_ENABLED;

	if (argc > 2)
		cmdline_arg = atoi(argv[2]);

	sigemptyset(&hsm_test_sigact.sa_mask);
	hsm_test_sigact.sa_flags = SA_SIGINFO;
	hsm_test_sigact.sa_sigaction = hsm_test_sig_handler;

	/* Register hsm test signal handler for SIGINT (CTRL+C) signal. */
	if (sigaction(SIGINT, &hsm_test_sigact, NULL)) {
		perror("failed to register hsm_test_sig_handler\n");
		return 0;
	}

	se_lib_serv_args.mu_type = HSM1;
	err = se_lib_open_service(&se_lib_serv_args, &se_lib_serv_hdl);
	if (err != HSM_NO_ERROR) {
		printf("SE lib open service failed err:0x%x\n", err);
		goto ginfo_out;
	}

	open_session_args[i].mu_type = HSM1;
	err = hsm_open_session(&open_session_args[i],
			       &hsm_session_hdl);
	if (err != HSM_NO_ERROR) {
		printf("hsm_open_session failed err:0x%x\n", err);
		goto ginfo_out;
	}
	printf("hsm_open_session PASS 0x%x\n", hsm_session_hdl);

#ifdef PSA_COMPLIANT
	err = hsm_get_storage_status(hsm_session_hdl, 0, &storage_status);
	if (err == HSM_NO_ERROR)
		print_hsm_storage_status(storage_status);

	if (se_get_soc_id() == SOC_IMX95 ||
	    (se_get_soc_id() & SOC_MASK_IMX94) == SOC_IMX94 ||
	    se_get_soc_id() == SOC_IMX937 ||
	    se_get_soc_id() == SOC_IMX952) {
		test_ele_blob_unblob(hsm_session_hdl, NULL, 0);
		test_ele_blob_unblob(hsm_session_hdl, "abcdefghijklmnopqrstuvwxyz", 5);
	}

	if (se_get_soc_id() == SOC_IMX95 ||
	    se_get_soc_id() == SOC_IMX937 ||
	    se_get_soc_id() == SOC_IMX952)
		test_mono_counter(hsm_session_hdl);

#endif

#ifdef WRITE_SHE_KEYS
	write_fuse(hsm_session_hdl);
#endif
	print_global_info();
	if (argc == 2 && (strcmp("--info", argv[1]) == 0 ||
			  strcmp("-i", argv[1]) == 0))
		goto ginfo_out;

	get_device_info(hsm_session_hdl);
	perform_dev_attestation(hsm_session_hdl);
#ifdef PSA_COMPLIANT
	ret = test_get_fw_version(hsm_session_hdl);
	printf("test_get_fw_version ret:0x%x\n", ret);
#endif
	/* To test this api, customised firmware is used.
	 * Hence commenting this test.
	 */
	//lc_update_info(hsm_session_hdl, HSM_OEM_OPEN_STATE);

#ifdef PSA_COMPLIANT
	/* Check the latest NVM/storage open status, before executing related
	 * testcases. If Storage not opened yet, or failed to fetch the status,
	 * then skip all the NVM/storage dependent tests, to avoid HSM services
	 * disabled scenario.
	 */
	err = hsm_get_storage_status(hsm_session_hdl, 0, &storage_status);
	if (err != HSM_NO_ERROR || storage_status != HSM_STORAGE_STATUS_OPENED)
		goto ginfo_out;
#endif

	hsm_key_store_args.key_store_identifier = REGULAR_KEY_STORE_ID;
	hsm_key_store_args.authentication_nonce = REGULAR_KEY_STORE_NOUNCE;
	hsm_key_store_args.flags            = HSM_SVC_KEY_STORE_FLAGS_CREATE;

#ifndef PSA_COMPLIANT
	hsm_key_store_args.max_updates_number   = 100;
#else
	err = test_key_store_status(hsm_session_hdl, REGULAR_KEY_STORE_ID);
	if (err)
		goto ginfo_out;
#endif
	printf("hsm_open_key_store_service for key_id = 0x%x, flags = 0x%x\n",
	       hsm_key_store_args.key_store_identifier,
	       hsm_key_store_args.flags);
	err = hsm_open_key_store_service(hsm_session_hdl,
					 &hsm_key_store_args,
					 &key_store_hdl);

	if (err == HSM_KEY_STORE_CONFLICT) {
		hsm_key_store_args.flags &= ~HSM_SVC_KEY_STORE_FLAGS_CREATE;
		err = hsm_open_key_store_service(hsm_session_hdl,
						 &hsm_key_store_args,
						 &key_store_hdl);
	}
	if (err) {
		printf("\nhsm_open_key_store_service ret:0x%x\n", err);
		goto ginfo_out;
	}

	/* execute tests on non-shared key store */
	err = execute_hsm_tests(hsm_key_store_args.key_store_identifier);
	if (err)
		goto ginfo_out;

	/* Execute Test Vectors on non-shared key store */
	if (argc > 1 && (strcmp("--rsa", argv[1]) != 0)) {
		tv_tests_run(hsm_key_store_args.key_store_hdl, argv[1]);
	} else {
		printf("\n\nTest Vector Tests Usage: ele_hsm_test <tv_file_path>\n");
		tv_tests_run(hsm_key_store_args.key_store_hdl, NULL);
	}

#ifdef PSA_COMPLIANT
	err = test_key_store_status(hsm_session_hdl, REGULAR_KEY_STORE_ID);
	if (err)
		goto ginfo_out;

	/* Test shared keystores */
	for (i = 0; i < HSM_TEST_SESSIONS; i++) {
		if (i > 0) {
			open_session_args[i].mu_type = HSM1;
			err = hsm_open_session(&open_session_args[i],
					       &hsm_session_hdl);
			if (err != HSM_NO_ERROR) {
				printf("hsm_open_session[%d] failed err:0x%x\n", i, err);
				goto ginfo_out;
			}
			printf("hsm_open_session[%d] PASS 0x%x\n", i, hsm_session_hdl);
		}

		key_store_args[i].key_store_identifier = SHARED_KEY_STORE_ID;
		key_store_args[i].authentication_nonce = SHARED_KEY_STORE_NOUNCE;
		key_store_args[i].flags		       = HSM_SVC_KEY_STORE_FLAGS_CREATE |
							 HSM_SVC_KEY_STORE_FLAGS_SHARED;

		err = test_key_store_status(hsm_session_hdl, SHARED_KEY_STORE_ID);
		if (err)
			goto ginfo_out;

		printf("hsm_open_key_store_service for key_id = 0x%x, flags = 0x%x\n",
		       key_store_args[i].key_store_identifier, key_store_args[i].flags);
		err = hsm_open_key_store_service(hsm_session_hdl,
						 &key_store_args[i],
						 &key_store_hdl);

		if (err == HSM_KEY_STORE_CONFLICT) {
			key_store_args[i].flags &= ~HSM_SVC_KEY_STORE_FLAGS_CREATE;
			err = hsm_open_key_store_service(hsm_session_hdl,
							 &key_store_args[i],
							 &key_store_hdl);
		}
		if (err) {
			printf("\nhsm_open_key_store_service ret:0x%x\n", err);
			goto ginfo_out;
		}

		/* execute tests on shared key store */
		err = execute_hsm_tests(key_store_args[i].key_store_identifier);
		if (err)
			goto ginfo_out;

		err = test_key_store_status(hsm_session_hdl, SHARED_KEY_STORE_ID);
		if (err)
			goto ginfo_out;
	}
#endif

ginfo_out:

	/* close non-shared key store,opened on HSM Session 0 */
	if (hsm_key_store_args.key_store_hdl) {
		err = hsm_close_key_store_service
			(hsm_key_store_args.key_store_hdl);
		printf("hsm_close_key_store_service[%d] ret:0x%x\n", i, err);
		hsm_key_store_args.key_store_hdl = 0;
	}

	for (i = 0; i < HSM_TEST_SESSIONS; i++) {
		/* close shared key stores */
		if (key_store_args[i].key_store_hdl) {
			err = hsm_close_key_store_service
				(key_store_args[i].key_store_hdl);
			printf("hsm_close_key_store_service[%d] ret:0x%x\n", i, err);
			key_store_args[i].key_store_hdl = 0;
		}

		if (open_session_args[i].session_hdl) {
			err = hsm_close_session(open_session_args[i].session_hdl);
			printf("hsm_close_session[%d] ret:0x%x\n", i, err);
			open_session_args[i].session_hdl = 0;
		}
	}

	if (se_lib_serv_args.se_lib_serv_hdl) {
		se_lib_close_service(se_lib_serv_args.se_lib_serv_hdl);
		se_lib_serv_args.se_lib_serv_hdl = 0;
	}

	if (err == HSM_FEATURE_DISABLED) {
		printf("\n*************** ERROR: HSM Feature Disabled ***************\n");
		printf(" > NVM services might be used, without starting NVM-Daemon.\n");
		printf(" > Need to restart the board to use ELE FW services.\n");
		printf("***********************************************************\n");
	}
	return 0;
}
