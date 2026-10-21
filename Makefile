# SPDX-License-Identifier: BSD-3-Clause
#
# Copyright 2019-2026 NXP
#

CFLAGS := -O1 -Werror -Wformat -fPIC
LDFLAGS =
DESTDIR ?= export
BINDIR ?= /usr/bin
libdir ?= /usr/lib
LIBDIR = $(libdir)
INCLUDEDIR ?= /usr/include
SYSTEMD_DIR ?= /etc/systemd/system
ETC_DIR ?= /etc
DATA_DIR ?= /usr/share
TEST_VECTOR_DEFAULT_DIR ?= $(DATA_DIR)/se/test_vectors
SHE_TEST_VECTOR_DEFAULT_DIR ?= $(DATA_DIR)/se/she_test_vectors/
V2X_HSM_TEST_VECTOR_DEFAULT_DIR ?= $(DATA_DIR)/se/
TARGET_README_DIR ?= $(DATA_DIR)/se
PLAT ?= seco
MAJOR_VER := 1
DEFINES += -DLIB_MAJOR_VERSION=${MAJOR_VER}
INCLUDE_HEADERS_CP =
STAGE_DIR := stage_dir

NVMD_CONF_FILE = nvmd.conf
NVM_DAEMON = nvm_daemon
SYSTEMD_NVM_SERVICE = $(NVM_DAEMON).service
NVMD_CONFIG_SCRIPT = nvmd_conf_setup.sh
SE_TOOL = se_tools

EXPORT_SE_TOOL =
EXPORT_NVM_DAEMON =
EXPORT_NVMD_CONF_FILE =
EXPORT_SYSTEMD_NVM_SERVICE =
EXPORT_V2X_NVM_DAEMON =
EXPORT_V2X_SHE_NVMD_CONF_FILE =
EXPORT_V2X_SHE_SYSTEMD_NVM_SERVICE =
EXPORT_V2X_HSM_NVMD_CONF_FILE =
EXPORT_V2X_HSM_SYSTEMD_NVM_SERVICE =

SE_SCRIPTS_PATH := ./scripts/
OPENSSL_PATH ?= ../openssl/
MBEDTLS_PATH ?= ../mbedtls/
SE_VER_FILE := ./include/hsm/internal/se_version.h

ifdef COVERAGE
GCOV_FLAGS :=-fprofile-arcs -ftest-coverage
endif

PLAT_PATH := src/plat/$(PLAT)
PLAT_COMMON_PATH := src/common

INCLUDE_PATHS := -I${PLAT_PATH}/include -I${PLAT_COMMON_PATH}/include -Iinclude -Iinclude/hsm -Iinclude/she -Iinclude/common -Iinclude/crrm -Iinclude/prime

NVM_OBJECTS := \
	$(PLAT_COMMON_PATH)/nvm/nvm_manager.o \
	$(PLAT_COMMON_PATH)/nvm/nvm_blob_conversion.o\
	$(PLAT_PATH)/nvm_os_abs_linux.o

OBJECTS	:= $(NVM_OBJECTS)\
	$(PLAT_COMMON_PATH)/sab_messaging.o \
	$(PLAT_COMMON_PATH)/sab_common_err.o \
	$(PLAT_COMMON_PATH)/she_lib.o \
	$(PLAT_COMMON_PATH)/hsm_lib.o \
	$(PLAT_COMMON_PATH)/crrm_lib.o \
	$(PLAT_COMMON_PATH)/prime_lib.o

NVM_LIB :=
NVM_LIB_MAJOR :=
HSM_LIB :=
HSM_LIB_MAJOR :=
SHE_LIB :=
SHE_LIB_MAJOR :=
SO_EXT =
CRRM_LIB :=
CRRM_LIB_MAJOR :=
PRIME_LIB :=
PRIME_LIB_MAJOR :=

include $(PLAT_COMMON_PATH)/sab_msg/sab_msg.mk
include $(PLAT_COMMON_PATH)/hsm_api/hsm_api.mk
include $(PLAT_COMMON_PATH)/she_api/she_api.mk
include $(PLAT_COMMON_PATH)/crrm_api/crrm_api.mk
include $(PLAT_COMMON_PATH)/prime_api/prime_api.mk
include $(PLAT_PATH)/$(PLAT).mk

TEST_COMMON_TV_PATH := test/common/test_vectors/$(PSA)
SHE_TEST_COMMON_TV_PATH := test/she/she_test_vectors/common/
SHE_TEST_README_PATH := test/she/she_test_vectors/README
SHE_TEST_V2X_TV_PATH := test/she/she_test_vectors/v2x/
V2X_HSM_TV_PATH := test/v2x/v2x_hsm_test_vectors/

LIB_NAMES := $(HSM_LIB_NAME) $(NVM_LIB_NAME) $(SHE_LIB_NAME) $(CRRM_LIB_NAME) $(PRIME_LIB_NAME)

all_tests:= $(SHE_TEST) $(HSM_TEST) $(HSM_PERF_TEST) $(V2X_HSM_TEST) $(V2X_SHE_TEST) $(CRRM_TEST) $(SE_TOOL) $(PRIME_TEST)
all_tools:= $(SE_TOOL)
all_libs:= $(SHE_LIB) $(NVM_LIB) $(HSM_LIB) $(CRRM_LIB) $(PRIME_LIB)

# Make targets, must need NVM-Daemon to run successfully.
tests: | install_version build_tests
	@$(MAKE) clean_ver_hfile
tools: | install_version build_tools
	@$(MAKE) clean_ver_hfile
libs: | install_version build_libs
	@$(MAKE) clean_ver_hfile
all: | install_version build_all
	@$(MAKE) clean_ver_hfile

build_tests: $(all_tests) $(NVM_DAEMON)
build_tools: $(all_tools) $(NVM_DAEMON)
build_libs: $(all_libs) $(NVM_DAEMON)
build_all: $(all_libs) $(all_tests) $(NVM_DAEMON)

.PHONY: all clean

%.o: %.c
	@echo "  HOSTCC  $<"
	${CC} -c ${CFLAGS} ${GCOV_FLAGS} ${INCLUDE_PATHS} $< -o $@

# se_global_info.c includes the generated version header. Order each
# per-library object after the header is written, otherwise a parallel
# build can compile one before it exists.
$(PLAT_COMMON_PATH)/se_global_info.hsm.o \
$(PLAT_COMMON_PATH)/se_global_info.she.o \
$(PLAT_COMMON_PATH)/se_global_info.crrm.o: | install_version

# Symbol export map (linker version script): keeps the public API families
# global and makes the internal symbols local.
SE_VERSION_SCRIPT := -Wl,--version-script=src/common/se_exports.map

# Bind the calls a library makes to the common interfaces to its own definitions
# at link time. Both libraries export those names, so a reference left to the
# dynamic linker is answered by whichever library was loaded first. Functions
# only: the common interfaces are all functions, and data semantics are unchanged.
SE_SYMBOLIC := -Wl,-Bsymbolic-functions

# Only the libraries that an application may load together need the symbol
# isolation. The platform makefile opts its libraries in by setting these to
# $(SE_SYMVER_FLAGS).
SE_SYMVER_FLAGS = $(SE_VERSION_SCRIPT) $(SE_SYMBOLIC)
HSM_LIB_SYMVER = $(if $(SE_SYMVER_HSM),$(SE_SYMVER_FLAGS),)
SHE_LIB_SYMVER = $(if $(SE_SYMVER_SHE),$(SE_SYMVER_FLAGS),)

# Per-library copies of the shared common objects that define the common
# public symbols, each compiled with SE_DUAL_LIB set to that library's prefix
# so the same source emits a unique prefixed strong alias per library (bare
# name retained).
SE_HSM_PREFIX = $(if $(SE_SYMVER_HSM),-DSE_DUAL_LIB=hsm_,)
SE_SHE_PREFIX = $(if $(SE_SYMVER_SHE),-DSE_DUAL_LIB=she_,)

%.hsm.o: %.c
	@echo "  HOSTCC  $<"
	${CC} -c ${CFLAGS} ${GCOV_FLAGS} ${INCLUDE_PATHS} $(SE_HSM_PREFIX) $< -o $@
%.she.o: %.c
	@echo "  HOSTCC  $<"
	${CC} -c ${CFLAGS} ${GCOV_FLAGS} ${INCLUDE_PATHS} $(SE_SHE_PREFIX) $< -o $@
%.crrm.o: %.c
	@echo "  HOSTCC  $<"
	${CC} -c ${CFLAGS} ${GCOV_FLAGS} ${INCLUDE_PATHS} $< -o $@

# Per-library API objects need SE_DUAL_LIB set so internal references to the
# common symbols resolve to this library's own copies (see se_symver.h).
$(PLAT_COMMON_PATH)/hsm_api/%.o: $(PLAT_COMMON_PATH)/hsm_api/%.c
	@echo "  HOSTCC  $<"
	${CC} -c ${CFLAGS} ${GCOV_FLAGS} ${INCLUDE_PATHS} $(SE_HSM_PREFIX) $< -o $@
$(PLAT_COMMON_PATH)/she_api/%.o: $(PLAT_COMMON_PATH)/she_api/%.c
	@echo "  HOSTCC  $<"
	${CC} -c ${CFLAGS} ${GCOV_FLAGS} ${INCLUDE_PATHS} $(SE_SHE_PREFIX) $< -o $@
$(PLAT_COMMON_PATH)/crrm_api/%.o: $(PLAT_COMMON_PATH)/crrm_api/%.c
	@echo "  HOSTCC  $<"
	${CC} -c ${CFLAGS} ${GCOV_FLAGS} ${INCLUDE_PATHS} $< -o $@

# PRIME lib
$(PRIME_LIB): $(PRIME_LIB_OBJECTS)\
	$(PLAT_COMMON_PATH)/prime_lib.o \
	$(PLAT_OBJECTS) \
	$(PRIME_SAB_MSG_SRC) \
	$(PRIME_API_SRC)
	$(CC) -shared -Wl,-soname,$(PRIME_LIB_MAJOR) -fPIC -o $@ $^

# SHE lib
$(SHE_LIB): $(SHE_LIB_OBJECTS)\
	$(PLAT_COMMON_PATH)/she_lib.o \
	$(PLAT_PATH)/plat_err.o \
	$(PLAT_PATH)/$(PLAT)_utils.o \
	$(SHE_SAB_MSG_SRC) \
	$(PLAT_COMMON_PATH)/sab_msg/sab_session.o\
	$(SHE_API_SRC) \
	$(PLAT_COMMON_PATH)/sab_messaging.o \
	$(PLAT_COMMON_PATH)/sab_common_err.o \
	$(PLAT_PATH)/$(PLAT)_os_abs_linux.o
	$(CC) -shared -Wl,-soname,$(SHE_LIB_MAJOR) $(SHE_LIB_SYMVER) -fPIC -o $@ $^

# HSM lib
$(HSM_LIB): $(HSM_LIB_OBJECTS) \
	$(PLAT_COMMON_PATH)/hsm_lib.o \
	$(PLAT_PATH)/plat_err.o \
	$(PLAT_PATH)/$(PLAT)_utils.o \
	$(SAB_MSG_SRC) \
	$(PLAT_COMMON_PATH)/sab_msg/sab_session.o\
	$(HSM_API_SRC) \
	$(PLAT_COMMON_PATH)/sab_messaging.o \
	$(PLAT_COMMON_PATH)/sab_common_err.o \
	$(PLAT_PATH)/$(PLAT)_os_abs_linux.o
	$(CC) -shared -Wl,-soname,$(HSM_LIB_MAJOR) $(HSM_LIB_SYMVER) -fPIC -o $@ $^

# CRRM lib
$(CRRM_LIB): $(CRRM_LIB_OBJECTS) \
	$(PLAT_COMMON_PATH)/crrm_lib.o \
	$(PLAT_PATH)/plat_err.o \
	$(PLAT_PATH)/$(PLAT)_utils.o \
	$(CRRM_SAB_MSG_SRC) \
	$(PLAT_COMMON_PATH)/sab_msg/sab_session.o\
	$(CRRM_API_SRC) \
	$(PLAT_COMMON_PATH)/sab_messaging.o \
	$(PLAT_COMMON_PATH)/sab_common_err.o \
	$(PLAT_PATH)/$(PLAT)_os_abs_linux.o
	$(CC) -shared -Wl,-soname,$(CRRM_LIB_MAJOR) -fPIC -o $@ $^

# NVM manager lib
$(NVM_LIB): $(PLAT_COMMON_PATH)/nvm/nvm_manager.o\
	$(PLAT_COMMON_PATH)/nvm/nvm_blob_conversion.o\
	$(PLAT_COMMON_PATH)/sab_msg/sab_session.o\
	$(PLAT_COMMON_PATH)/sab_common_err.o\
	$(PLAT_COMMON_PATH)/sab_messaging.o \
	$(SAB_RCVMSG_SRC) \
	$(PLAT_PATH)/nvm_os_abs_linux.o\
	$(PLAT_PATH)/plat_err.o \
	$(PLAT_PATH)/$(PLAT)_os_abs_linux.o\
	$(PLAT_PATH)/$(PLAT)_utils.o
	$(CC) -shared -Wl,-soname,$(NVM_LIB_MAJOR) -fPIC -o $@ $^

#SHE test components
ifdef DEBUG
DEFINES=-DDEBUG
DEFINES=-DELE_DEBUG
endif

CFLAGS += ${DEFINES}
COMMON_TEST_OBJ=$(wildcard test/common/*.c)
MBEDTLS_TEST_OBJ=$(wildcard test/mbedtls/*.c)
HSM_TEST_PERF_OBJ := test/common/ele_perf.c \
			test/common/test_file_reader.c \
			test/common/test_storage_utils.c \
			test/common/test_utils.c \
			test/common/test_utils_tv.c \
			test/common/test_genkey_tv.c \
			test/common/test_cipher_tv.c \
			test/common/test_mac_tv.c \
			test/common/test_sign_verify_tv.c
COMMON_TEST_INC=-Itest/common/include/

SE_TOOL_OBJ= tools/se_tools.c \
	     test/common/test_utils.c \
	     test/common/test_dev_attest.c \
	     test/common/test_lc_update.c \
	     test/common/test_gen_ele_key_blob.c \
	     test/common/test_rng.c \
	     test/common/test_dev_getinfo.c

ifeq (${PLAT},ele)
SE_TOOL_OBJ += test/common/test_commit.c
SE_TOOL_OBJ += test/common/test_get_fw_version.c
endif

PRIME_TEST_OBJ= test/prime/*.c
HSM_TEST_OBJ= test/hsm/hsm_test.c $(COMMON_TEST_OBJ) $(MBEDTLS_TEST_OBJ)
HSM_PERF_TEST_OBJ= test/hsm/hsm_perf_test.c $(HSM_TEST_PERF_OBJ)
TEST_CFLAGS = -Wno-deprecated-declarations $(CFLAGS)
TEST_LDFLAGS = -L $(OPENSSL_PATH) -lcrypto $(LDFLAGS) -lcrypto -lpthread
TEST_CRRM_LDFLAGS = -L $(OPENSSL_PATH) -lcrypto
TEST_INCLUDE_PATHS = ${INCLUDE_PATHS} -I$(OPENSSL_PATH)/include

$(SE_TOOL): $(SE_TOOL_OBJ) $(HSM_LIB)
	$(CC) $^  -o $@ ${TEST_INCLUDE_PATHS} ${COMMON_TEST_INC} $(TEST_CFLAGS) $(GCOV_FLAGS)
$(PRIME_TEST): $(PRIME_TEST_OBJ) $(PRIME_LIB)
	$(CC) $^  -o $@ ${TEST_INCLUDE_PATHS} $(TEST_CFLAGS) $(LDFLAGS) $(GCOV_FLAGS)
$(HSM_TEST): $(HSM_TEST_OBJ) $(HSM_LIB)
	$(CC) $^  -o $@ ${TEST_INCLUDE_PATHS} ${TEST_INCLUDE_PATHS_MBEDTLS} ${COMMON_TEST_INC} $(TEST_CFLAGS) $(TEST_LDFLAGS) $(TEST_LDFLAGS_MBEDTLS) $(GCOV_FLAGS)
$(HSM_PERF_TEST): $(HSM_PERF_TEST_OBJ) $(HSM_LIB)
	$(CC) $^  -o $@ ${TEST_INCLUDE_PATHS} ${COMMON_TEST_INC} $(TEST_CFLAGS) $(TEST_PERF_CFLAGS) $(TEST_LDFLAGS) $(GCOV_FLAGS)

#CRRM test app
CRRM_TEST_OBJ=$(wildcard test/crrm/*.c)
$(CRRM_TEST): $(CRRM_TEST_OBJ) $(CRRM_LIB)
	$(CC) $^  -o $@ ${TEST_INCLUDE_PATHS} ${COMMON_TEST_INC} $(TEST_CFLAGS) $(TEST_CRRM_LDFLAGS) $(GCOV_FLAGS)

SHE_SHX_TEST_INC=-Itest/she/shx_src/include/
SHX_INC=-Itest/shx/include/

SHE_COMMON_TEST_OBJ=$(wildcard test/she/*.c)
SHX_SHE_COMMON_TEST_OBJ=$(wildcard test/she/shx_src/*.c)
SHX_COMMON_TEST_OBJ=$(wildcard test/shx/*.c)
SHE_TEST_OBJ= test/she/seco/she_test.c $(SHE_COMMON_TEST_OBJ) $(SHX_SHE_COMMON_TEST_OBJ) $(SHX_COMMON_TEST_OBJ)
#SHE test app
$(SHE_TEST): $(SHE_TEST_OBJ) $(SHE_LIB)
	$(CC) $^  -o $@ ${TEST_INCLUDE_PATHS} ${COMMON_TEST_INC} $(SHE_SHX_TEST_INC) $(SHX_INC) $(TEST_CFLAGS) $(GCOV_FLAGS)

V2X_SHE_TEST_OBJ= test/she/v2x/v2x_she_test.c $(SHE_COMMON_TEST_OBJ) $(SHX_SHE_COMMON_TEST_OBJ) $(SHX_COMMON_TEST_OBJ)
#V2X-SHE test app
$(V2X_SHE_TEST): $(V2X_SHE_TEST_OBJ) $(SHE_LIB)
	$(CC) $^  -o $@ ${TEST_INCLUDE_PATHS} ${COMMON_TEST_INC} $(SHE_SHX_TEST_INC) $(SHX_INC) $(TEST_CFLAGS) $(GCOV_FLAGS)

V2X_HSM_COMMON_TEST_OBJ=$(wildcard test/v2x/*.c)
V2X_HSM_SHX_TEST_INC=-Itest/v2x/shx_src/include/

SHX_V2X_HSM_COMMON_TEST_OBJ=$(wildcard test/v2x/shx_src/*.c)
#V2X-HSM test app
V2X_HSM_TEST_OBJ=$(V2X_HSM_COMMON_TEST_OBJ) $(SHX_V2X_HSM_COMMON_TEST_OBJ) \
			$(SHX_COMMON_TEST_OBJ) test/common/test_storage_utils.c

$(V2X_HSM_TEST): $(V2X_HSM_TEST_OBJ) $(HSM_LIB)
	$(CC) $^  -o $@ ${TEST_INCLUDE_PATHS} ${COMMON_TEST_INC} $(V2X_HSM_SHX_TEST_INC) $(SHX_INC) $(CFLAGS) $(TEST_LDFLAGS) -lpthread $(GCOV_FLAGS)

# NVM Daemon
NVM_D_OBJ= src/common/nvm/nvm_daemon.c
$(NVM_DAEMON): $(NVM_D_OBJ) $(NVM_LIB)
	$(CC) $^  -o $@ ${INCLUDE_PATHS} $(CFLAGS) $(LDFLAGS) -lpthread $(GCOV_FLAGS)

clean:
	rm -rf $(OBJECTS) *.gcno *.a *_test $(TEST_OBJ) $(all_libs) *.so* $(all_tools) $(all_tests) $(NVM_DAEMON) ${SE_VER_FILE} $(STAGE_DIR)

she_doc: include/she/she_api.h
	rm -rf doc/latex/
	rm -rf doc/rtf/
	doxygen doc/she/SECO_Doxyfile
	make -C ./doc/latex pdf
	cp doc/latex/refman.pdf doc/she_api_document.pdf
	cp doc/rtf/refman.rtf doc/she_api_document.rtf
	rm -rf doc/latex/
	rm -rf doc/rtf/

hsm_doc_ele: include/hsm/hsm_api.h
	rm -rf doc/latex/
	rm -rf doc/rtf/
	doxygen doc/hsm/ELE_Doxyfile
	make -C ./doc/latex pdf
	cp doc/latex/refman.pdf doc/ele_hsm_api_document.pdf
	cp doc/rtf/refman.rtf doc/ele_hsm_api_document.rtf
	rm -rf doc/latex/
	rm -rf doc/rtf/

hsm_doc_seco: include/hsm/hsm_api.h
	rm -rf doc/latex/
	doxygen doc/hsm/SECO_Doxyfile
	make -C ./doc/latex pdf
	cp doc/latex/refman.pdf doc/seco_hsm_api_document.pdf
	rm -rf doc/latex/

crrm_doc: include/crrm/crrm_api.h
	rm -rf doc/latex/
	rm -rf doc/rtf/
	doxygen doc/crrm/CRRM_Doxyfile
	make -C ./doc/latex pdf
	cp doc/latex/refman.pdf doc/crrm_api_document.pdf
	cp doc/rtf/refman.rtf doc/crrm_api_document.rtf
	rm -rf doc/latex/
	rm -rf doc/rtf/

prime_doc: include/prime/prime.h
	rm -rf doc/latex/
	doxygen doc/prime/PRIME_Doxyfile
	make -C ./doc/latex pdf
	cp doc/latex/refman.pdf doc/prime_api_document.pdf
	rm -rf doc/latex/

install: libs tools
	mkdir -p $(DESTDIR)$(LIBDIR) $(DESTDIR)$(INCLUDEDIR)
	$(foreach i, $(filter-out $(HSM_LIB_NAME) $(SHE_LIB_NAME), $(LIB_NAMES)),\
		ln -s -f $(i).$(SO_EXT) $(i).so.$(MAJOR_VER); \
		ln -s -f $(i).so.$(MAJOR_VER) $(i).so; \
		cp -av --no-preserve=ownership "$(i).$(SO_EXT)" "$(i).so.$(MAJOR_VER)" "$(i).so" $(DESTDIR)$(LIBDIR);)
	$(if $(SHE_LIB_NAME),\
		ln -s -f $(SHE_LIB) $(SHE_LIB_MAJOR); \
		ln -s -f $(SHE_LIB_MAJOR) $(SHE_LIB_NAME).so; \
		cp -av --no-preserve=ownership "$(SHE_LIB)" "$(SHE_LIB_MAJOR)" "$(SHE_LIB_NAME).so" $(DESTDIR)$(LIBDIR);)
	$(if $(HSM_LIB_NAME),\
		ln -s -f $(HSM_LIB) $(HSM_LIB_MAJOR); \
		ln -s -f $(HSM_LIB_MAJOR) $(HSM_LIB_NAME).so; \
		cp -av --no-preserve=ownership "$(HSM_LIB)" "$(HSM_LIB_MAJOR)" "$(HSM_LIB_NAME).so" $(DESTDIR)$(LIBDIR);)
	mkdir -p $(DESTDIR)$(BINDIR)
	$(prepare_seco_stage_files)
	$(EXPORT_SE_TOOL)
	$(EXPORT_NVM_DAEMON)
ifdef NVMD_CONFIG_SCRIPT
	cp $(SE_SCRIPTS_PATH)/$(NVMD_CONFIG_SCRIPT) $(DESTDIR)$(BINDIR)
	mkdir -p $(DESTDIR)$(SYSTEMD_DIR)
endif
	$(EXPORT_SYSTEMD_NVM_SERVICE)
	$(EXPORT_NVMD_CONF_FILE)
	mkdir -p $(DESTDIR)$(TARGET_README_DIR)
	cp README $(DESTDIR)$(TARGET_README_DIR)
	$(INCLUDE_HEADERS_CP)
	$(prepare_v2x_stage_files)
	$(EXPORT_V2X_NVM_DAEMON)
	$(EXPORT_V2X_SHE_SYSTEMD_NVM_SERVICE)
	$(EXPORT_V2X_SHE_NVMD_CONF_FILE)
	$(EXPORT_V2X_HSM_SYSTEMD_NVM_SERVICE)
	$(EXPORT_V2X_HSM_NVMD_CONF_FILE)

install_tests: install tests
	mkdir -p $(DESTDIR)$(BINDIR)
	cp $(all_tests) $(DESTDIR)$(BINDIR)
# TEST_COMMON_TV_PATH is set using $PSA.
# If $PSA is empty, TV(s) will not be copied.
ifdef PSA
	mkdir -p $(DESTDIR)$(TEST_VECTOR_DEFAULT_DIR)
	cp -r $(TEST_COMMON_TV_PATH) $(DESTDIR)$(TEST_VECTOR_DEFAULT_DIR)
endif
	$(MKDIR_SHE_TV)
	$(EXPORT_SHE_SHX_TV)
	$(EXPORT_SHE_V2X_SHX_TV)
	$(EXPORT_SHE_SHX_README)
	$(MKDIR_V2X_HSM_TV)
	$(EXPORT_V2X_HSM_SHX_TV)

install_version:
	echo "#ifndef SE_VERSION_H" > ${SE_VER_FILE}
	echo "#define SE_VERSION_H" >> ${SE_VER_FILE}
	@if test -d ".git"; then \
		echo "#define LIB_COMMIT_ID \"$(shell git rev-parse HEAD)\"" >> ${SE_VER_FILE}; \
	else \
		echo "#define LIB_COMMIT_ID \"unknown\"" >> ${SE_VER_FILE}; \
	fi
	cat se_version.txt >> ${SE_VER_FILE}
	echo "#endif" >> ${SE_VER_FILE}

clean_ver_hfile:
	rm -f ${SE_VER_FILE}

# The dual test must not inherit $(CFLAGS): it carries the platform DEFINES,
# including -DPSA_COMPLIANT, which would force the PSA layout on the SHE side.
DUAL_TEST_CFLAGS := -O1 -Werror -Wformat
DUAL_TEST_INC := -Itest/dual -Iinclude -Iinclude/common -Iinclude/hsm -Iinclude/hsm/internal \
	-Iinclude/she -Iinclude/she/internal -Iinclude/crrm -Iinclude/prime \
	-Isrc/common/sab_msg/include

# Dual-library test: the HSM and SHE sides are compiled separately because the
# PSA and non-PSA headers define different layouts for the same type names.
install_dual_test: test/dual/dual_lib_test.c test/dual/dual_hsm_side.c test/dual/dual_she_side.c test/dual/dual_lib_test.h
	mkdir -p $(DESTDIR)$(BINDIR)
	$(CC) -c $(DUAL_TEST_CFLAGS) $(GCOV_FLAGS) test/dual/dual_hsm_side.c \
		-o test/dual/dual_hsm_side.o $(DUAL_TEST_INC) -DPSA_COMPLIANT \
		-DSE_DUAL_LIB=hsm_
	$(CC) -c $(DUAL_TEST_CFLAGS) $(GCOV_FLAGS) test/dual/dual_she_side.c \
		-o test/dual/dual_she_side.o $(DUAL_TEST_INC) -DSE_DUAL_LIB=she_
	$(CC) $(DUAL_TEST_CFLAGS) $(GCOV_FLAGS) test/dual/dual_lib_test.c \
		test/dual/dual_hsm_side.o test/dual/dual_she_side.o \
		-o $(DESTDIR)$(BINDIR)/dual_lib_test $(DUAL_TEST_INC) \
		-L$(DESTDIR)$(LIBDIR) -lele_hsm -l_she -lpthread
	rm -f test/dual/dual_hsm_side.o test/dual/dual_she_side.o
