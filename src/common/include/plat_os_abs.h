// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2019-2026 NXP
 */


#ifndef PLAT_OS_ABS_H
#define PLAT_OS_ABS_H

/* standard types definitions. */
#if defined(__KERNEL__)
/* Linux kernel */
#include <linux/types.h>
#elif defined(__linux__)
#include <stdbool.h>
#include <stdio.h>
#include <stdint.h>
#endif

#include <plat_os_abs_def.h>
#include <time.h>

/**
 *  @defgroup group800 Abstraction layer
 * plat_libs code itself is independent from any OS or platform.
 * This abstraction layer defines the functions that should be implemented on
 * a specific OS or platform when porting Secure-Enclave Platform on it.
 *  @{
 */

/**
 * Opens a MU channel
 * Purpose of this function is to setup a communication channel using a messaging unit (MU)
 * between the caller of this function and Secure-Enclave Platform.
 * This session is uniquely identified by a platform handle.
 * The pointer to this handle is returned here and has to be provided by the user
 * on each call to platform dependent functions.
 * The details of the plat_os_abs_hdl structure are not described in this API so
 * it can be custmized for each OS/platform porting.
 *
 * One physical MU can be shared between several sessions but concurrent access
 * should be protected. Secure-Enclave Platform can only process one command at a time.
 * Once a command has been sent to the platform, no other command should be sent on the
 * physical MU (even by other sessions sharing same physical MU) until the response has
 * been received.
 * (but a response to a command from the Secure-Enclave Platform should not be blocked
 * - e.g. in storage case)
 *
 * The mapping between physical MUs and sessions is considered as platform dependent.
 * So no assumption are made about this by the caller.
 *
 * \param type constant indicating for which purpose will be used this channel (see defines below)
 * \param mu_params pointer where the MU params for this channel should be written. It is up to this
 *                  abstraction layer to provide a mapping between channel types and associated MU
 *                  params. Caller need to know these information to fill some Secure-Enclave Platform
 *                  messages.
 *
 * \return pointer to the MU channel handle.
 */
struct plat_os_abs_hdl *plat_os_abs_open_mu_channel(uint32_t type, struct plat_mu_params *mu_params);

/**
 * Check if the V2X accelerator is present on this HW
 *
 *\return null if V2X HW is not available. Not null if present.
 */
uint32_t plat_os_abs_has_v2x_hw(void);


/**
 * Close a previously opened session.
 *
 *\param phdl pointer to the session handle to be closed.
 */
void plat_os_abs_close_session(struct plat_os_abs_hdl *phdl);


/**
 * Send a message to Secure-Enclave Platform over a messaging unit.
 *
 * A message is made of 1 or more 32bits words.
 * The 1st word is an header containing the length of the message and its type (command or response)
 * The following protocol has to be respected when sending a message to Secure-Enclave Platform:
 * - Write the header in TR0 of the MU
 * - Send and interrupt to platform. Thanks to GI0 bit in CR register of the MU.
 * - Write other words of the message. Word at index n in the message has to be written in TR[n%4] register of the MU.
 * - Write to a TRx register has to be performed only when the corresponding TEx bit in SR register is equal to 1 (indicating that the TRx register is empty).
 *
 * Note that a physical MU can be shared between several sessions.
 * Concurent access to the physical MU should be prevented (Secure-Enclave Platform, process commands one by one).
 * So this API should block until the physical MU is available for this session.
 *
 * \param phdl pointer to handle identifying the session to be used to carry the message.
 * \param message pointer to the message itself. It has to be aligned on 32bits.
 * \param size size in bytes of the message. It has to be multiple of 4 bytes.
 *
 * \return length in bytes written to the MU or negative value in case of error
 */
uint32_t plat_os_abs_send_mu_message(struct plat_os_abs_hdl *phdl,
				     uint32_t *message,
				     uint32_t size);

/**
 * Read a message from Secure-Enclave Platform, over a messaging unit.
 *
 * This API is blocking until a message is sent by Secure-Enclave Platform.
 *
 * A message is made of 1 or more 32bits words.
 * The 1st word is an header containing the length of the message and its type (command or response)
 *
 * When receiving MU's GI0 interrupt from Secure-Enclave Platform, this API should:
 * - read the header in RR0 of the MU and extract its length
 * - send and interrupt to platform, thanks to GI0 bit in CR register of the MU
 * - write other words of the message. word at index n in the message has to be written in TR[n%4] register of the MU.
 *
 * Note: Write to a TRx register has to be performed only when the corresponding TEx bit in SR register is equal to 1 (indicating that the TRx register is empty).
 *
 * Typically for SHE this API will be called right after having sent a command to Secure-Enclave Platform
 * in order to get the response. And for Storage an infinite loop will wait on this blocking
 * API for a command from Secure-Enclave Platform.
 *
 * \param phdl pointer to handle identifying the session to be used to carry the message.
 * \param message pointer to the message itself. It has to be aligned on 32bits.
 * \param size size in bytes of the message. It has to be multiple of 4 bytes.
 *
 * \return length in bytes read from the MU or negative value in case of error
 */
uint32_t plat_os_abs_read_mu_message(struct plat_os_abs_hdl *phdl,
				     uint32_t *message,
				     uint32_t size);

/**
 * Configure the use of shared buffer in secure memory
 *
 * Secure-Enclave Platform allocates a shared buffer in secure memory to exchange data. Offset in secure memory and
 * sizes are provided by Secure-Enclave Platform in a message decoded by caller. These information are provided to
 * the platform dependent layer through this API to avoid parsing incoming messages here.
 *
 * \param phdl pointer to the session handle associated to this shared buffer.
 * \param shared_buf_offset offset of the shared buffer in secure memory.
 * \param size size in bytes of the allocated shared buffer.
 *
 * \return 0 in case of success. Any other value means error.
 */
int32_t plat_os_abs_configure_shared_buf(struct plat_os_abs_hdl *phdl, uint32_t shared_buf_off, uint32_t size);

/**
 * Configure the use of shared buffer in secure memory
 *
 * Secure-Enclave Platform allocates a shared buffer in secure memory to
 * exchange data. Offset in secure memory and sizes are provided by Secure-Enclave
 * Platform in a message decoded by caller. These information are provided to
 * the platform dependent layer through this API to avoid parsing incoming messages here.
 *
 * \param phdl pointer to the session handle associated to this shared buffer.
 * \param shared_buf_offset offset of the shared buffer in secure memory.
 * \param size allocated shared buffer size in bytes.
 *
 * \return PLAT_SUCCESS in case of success. Any other value means error.
 */
uint32_t plat_os_abs_configure_shared_buf_v2(struct plat_os_abs_hdl *phdl,
					     uint32_t shared_buf_off,
					     uint32_t size);
/**
 * Get SoC Info (SoC ID, SoC Rev, board type)
 *
 * \param phdl pointer to the session handle
 * \param soc_id pointer to get the soc_id
 * \param soc_rev pointer to get the soc_rev
 * \param board_type pointer to get the board type
 *
 * \return PLAT_SUCCESS/PLAT_FAILURE
 *
 */
uint32_t plat_os_abs_get_soc_info(struct plat_os_abs_hdl *phdl,
				  uint16_t *soc_id,
				  uint16_t *soc_rev,
				  uint8_t *board_type);
/**
 * Setup data buffer for command processing
 *
 * The command messages sent to Secure-Enclave Platform, most of the time do not carry the data to be processed.
 * It uses pointers instead.
 *
 * This API is used to make sure the data are available to Secure-Enclave Platform when it receive a command and also that
 * the result can be accessed by the caller after Secure-Enclave Platform sent the response, by either:
 *  - copy to/from dedicated shared buffer in secure memory
 *  - or perform appropriate cache management when using buffers in DDR
 * It also provides the address to be inserted into the message to be sent to Secure-Enclave Platform: either the
 * physical address or the offset in the shared buffer (see options below) yo be used by Secure-Enclave Platform.
 *
 * Several options are available to describe the buffers.
 * DATA_BUF_IS_INPUT: the buffer described here is input to the next command. Otherwise this is an output.
 * DATA_BUF_USE_SEC_MEM: the data should be copied to the shared buffer in secure memory or the output will
 * be stored by  Secure-Enclave Platform, in it. It is expected that the buffers will be allocated in a contiguous
 * manner in this shared memory since some optimizations depend on this (fast MAC).
 * If not set any other memory can be used (e.g. DDR). In this case this API should take care of cache coherency
 * and access rights before Secure-Enclave Platform, tries access the physical memory.
 * when using secure mem.
 * DATA_BUF_SHORT_ADDR: (only possible when using secure memory) returns the offset in secure memory (16bits)
 * instead of full 64bits address (used to reduce the size of some Secure-Enclave Platform messages).
 *
 * Once this API has been called the buffers should no more be accessed by the caller until the command has
 * been sent to Secure-Enclave Platform and its response has been received.
 *
 * \param phdl pointer to the session handle for which this data buffer is used.
 * \param src pointer to the data if input or to the area where the output should be written.
 * \param size size in bytes of the input data or max size of the output.
 * \param flags data buffer options as described above. Interpreted as a bit-field.
 *
 * \return the address to be inserted in the message to Secure-Enclave Platform, to indicate him this buffer.
 *
 * Deprecated, do not use in new code: a set-up failure is returned as address
 * 0, which a command cannot tell apart from an absent buffer, so a caller
 * ends up sending the command with a NULL buffer. Use
 * plat_os_abs_data_buf_v2(), or set_data_buf_addr() in message builders.
 * Kept only because the symbol is exported by the shared libraries.
 */
uint64_t plat_os_abs_data_buf(struct plat_os_abs_hdl *phdl, uint8_t *src, uint32_t size, uint32_t flags);
#define DATA_BUF_IS_OUTPUT        0x00u
#define DATA_BUF_IS_IN_OUT        0x10u
#define DATA_BUF_IS_INPUT         0x01u
#define DATA_BUF_USE_SEC_MEM      0x02u
#define DATA_BUF_SHORT_ADDR       0x04u
#define DATA_BUF_SHE_V2X	  0x08u
#define DATA_BUF_RESET_ON_ERROR   0x20u
#define SEC_MEM_SHORT_ADDR_MASK   0xFFFFu

/**
 * Enhanced PLAT API for Setup data buffer for command processing.
 *
 * \param phdl pointer to the session handle for which this data buffer is used
 * \param addr the address to be inserted in the message to Secure-Enclave
 * Platform, to indicate him this buffer.
 * \param src pointer to the data if input or to the area where the output
 * should be written.
 * \param size length in bytes of the input data or max size of the output.
 * \param flags data buffer options as described above. Interpreted as a bit-field.
 *
 * \return error code, PLAT_SUCCESS in case of success, failure otherwise.
 */
uint32_t plat_os_abs_data_buf_v2(struct plat_os_abs_hdl *phdl,
				 uint64_t *addr,
				 uint8_t *src,
				 uint32_t size,
				 uint32_t flags);
/**
 * Compute the CRC of a buffer.
 *
 * Used for basic check of integrity on the storage to avoid sending a corrupted blob to Secure-Enclave Platform.
 * No strong security requirement here, since Secure-Enclave Platform will perform more robust integrity check on
 * the blob.
 *
 * CRC computation is abstracted here in order to let the possibility to use some platform optimized
 * library instead of re-implementing.
 *
 * \param data pointer to the data on which the CRC must be computed.
 * \size size in bytes of the data
 *
 * \return 32bits value of the CRC.
 */
uint32_t plat_os_abs_crc(uint8_t *data, uint32_t size);

/**
 * Force all bytes of a buffer to a given value.
 *
 * \param dst address of the buffer to be overwriten
 * \param val value to be written in every bytes of the buffer
 * \param len number of bytes to be written
 *
 */
void plat_os_abs_memset(uint8_t *dst, uint8_t val, uint32_t len);

/**
 * Copy the content of a buffer to another location.
 *
 * \param dst pointer to the destination buffer where data should be copied
 * \param src pointer to the source buffer from where data should be copied
 * \param len number of bytes to be copied
 */
void plat_os_abs_memcpy(uint8_t *dst, uint8_t *src, uint32_t len);

/**
 * Copy the content of a buffer to another location.
 *
 * \param dst pointer to the destination buffer where data should be copied
 * \param src pointer to the source buffer from where data should be copied
 * \param len number of bytes to be copied
 *
 * \return error code, PLAT_SUCCESS in case of success, failure otherwise.
 */
uint32_t plat_os_abs_memcpy_v2(uint8_t *dst, uint8_t *src, uint32_t len);

/**
 * Dynamically allocate memory.
 *
 * \param size number of bytes to be allocated
 *
 * \return pointer to the allocated buffer or NULL in case of error.
 */
uint8_t *plat_os_abs_malloc(uint32_t size);

/**
 * Dynamically allocate memory.
 *
 * \param mem_p pointer to the pointer to get allocated memory address
 * \param size number of bytes to be allocated
 *
 * \return error code, PLAT_SUCCESS in case of success, failure otherwise.
 */
uint32_t plat_os_abs_malloc_v2(uint8_t **mem_p, uint32_t size);

/**
 * Free a previously allocated buffer.
 *
 * \param ptr pointer to the buffer to free
 *
 */
void plat_os_abs_free(void *ptr);

/**
 * Write data to the non volatile storage.
 *
 * \param phdl pointer to the session handle for which this data buffer is used.
 * \param src pointer to the data to be written to storage.
 * \param size number of bytes to be written.
 * \param nvm_storage_fname name of NVM storage file-name
 *
 * \return number of bytes written.
 */
uint32_t plat_os_abs_storage_write(struct plat_os_abs_hdl *phdl,
				   uint8_t *src, uint32_t size,
				   uint8_t *nvm_storage_fname);

/**
 * Read data from the non volatile storage.
 *
 * \param phdl pointer to the session handle for which this data buffer is used.
 * \param dst pointer to the data where data read from the storage should be copied.
 * \param size number of bytes to be read.
 * \param nvm_storage_fname name of NVM storage file-name
 *
 * \return number of bytes read.
 */
uint32_t plat_os_abs_storage_read(struct plat_os_abs_hdl *phdl,
				  uint8_t *dst, uint32_t size,
				  uint8_t *nvm_storage_fname);

/**
 * Write a subset of data to the non volatile storage.
 *
 * In case of large storage Secure-Enclave Platform will split it in "chunks" that will be
 * encrypted in blobs.
 * A unique identifier within the system allow the storage manager to store and read it without
 * ambiguity.
 *
 * \param phdl pointer to the session handle for which this data buffer is used.
 * \param src pointer to the data to be written to storage.
 * \param size number of bytes to be written.
 * \param blob_id unique identifier of the blob corresponding to the storage
 *  chunk to be written
 * \param nvm_storage_dname name of NVM storage directory-name
 *
 * \return number of bytes written.
 */
uint32_t plat_os_abs_storage_write_chunk(struct plat_os_abs_hdl *phdl,
					 uint8_t *src,
					 uint32_t size,
					 struct sab_blob_id *blob_id,
					 uint8_t *nvm_storage_dname);

/**
 * Read a subset of data from the non volatile storage.
 *
 * In case of large storage Secure-Enclave Platform will split it in "chunks" that will be
 * encrypted in blobs.
 * A unique identifier within the system allow the storage manager to store and read it without
 * ambiguity.
 *
 * \param phdl pointer to the session handle for which this data buffer is used.
 * \param dst pointer to the data where data read from the storage should be copied.
 * \param size number of bytes to be read.
 * \param blob_id unique identifier of the blob corresponding to the storage
 *  chunk to be read
 * \param nvm_storage_dname name of NVM storage directory-name
 *
 * \return number of bytes read.
 */
uint32_t plat_os_abs_storage_read_chunk(struct plat_os_abs_hdl *phdl,
					uint8_t *dst, uint32_t size,
					struct sab_blob_id *blob_id,
					uint8_t *nvm_storage_dname);

/**
 * Start the RNG from a system point of view.
 *
 * \param phdl pointer to the session handle for which this data buffer is used.
 */
void plat_os_abs_start_system_rng(struct plat_os_abs_hdl *phdl);

/**
 * Send a signed message to Secure-Enclave Platform.
 *
 * Purpose is to unlock the creation of a storage in some specific cases.
 *
 * \param signed_message pointer to the signed message.
 * \param msg_len length of the signed message
 */
uint32_t plat_os_abs_send_signed_message(struct plat_os_abs_hdl *phdl,
					 uint8_t *signed_message,
					 uint32_t msg_len);
/**
 * Enhanced PLAT API to Send a signed message.
 *
 * \param signed_message pointer to the signed message.
 * \param msg_len length of the signed message
 */
uint32_t plat_os_abs_send_signed_message_v2(struct plat_os_abs_hdl *phdl,
					    uint8_t *signed_message,
					    uint32_t msg_len);

/**
 * Get the file path of a chunk.
 *
 * \param path file path. Allocated in this function. Must be freed by caller.
 * \param nvm_storage_dname name of NVM storage directory-name.
 * \param blob_id unique identifier of the blob corresponding to the chunk.
 *
 * \return 0 in case of error. Any other value means success.
 */
uint32_t get_chunk_file_path(char **path,
			     uint8_t *nvm_storage_dname,
			     struct sab_blob_id *blob_id);

/**
 * Remove a file if it exists.
 *
 * \param filename path of the file to remove.
 * \param dirname path of the directory.
 *
 * \return PLAT_SUCCESS on success, PLAT_FAILURE on failure.
 */
uint32_t plat_os_abs_storage_remove_file(char *filename, char *dirname);

/**
 * Get start and end timestamps in kernel for a crypto operation.
 * \param phdl pointer to the session handle for which this data buffer is used.
 * \param t_start pointer to the timespec structure to be populated by start
 *  timer.
 * \param t_end pointer to the timespec structure to be populated by end timer.
 */
uint32_t plat_get_perf_timer(struct plat_os_abs_hdl *phdl,
			     struct timespec *t_start,
			     struct timespec *t_end);

/**
 * Get start and end timestamps in kernel for a crypto operation.
 * \param phdl pointer to the session handle for which this data buffer is used.
 * \param t_start pointer to the timespec structure to be populated by start
 *  timer.
 * \param t_end pointer to the timespec structure to be populated by end timer.
 */
uint32_t plat_os_abs_cmd_snd_rcv_rsp(struct plat_os_abs_hdl *phdl,
				     uint32_t *tx_buf, uint32_t *tx_buf_sz,
				     uint32_t *rx_buf, uint32_t *rx_buf_sz);

/**
 * Set the MU channel for NVM usage
 *
 *\param type constant indicating type of the NVM
 *\param phdl pointer to the session handle
 *
 * \return PLAT_SUCCESS/PLAT_FAILURE
 */
uint32_t plat_os_abs_set_mu_chnl_as_nvm(uint32_t type, struct plat_os_abs_hdl *phdl);
#ifdef PSA_COMPLIANT
/**
 * Open a directory for reading its contents.
 *
 * This function opens a directory to allow iteration through its files.
 * The returned handle should be used with plat_os_abs_read_dir() to read
 * directory entries and must be closed with plat_os_abs_close_dir() when done.
 *
 * \param dirname pointer to the directory path to open (null-terminated string).
 *
 * \return pointer to directory handle on success, NULL on failure.
 */
void *plat_os_abs_open_dir(uint8_t *dirname);

/**
 * Read the next entry from an open directory.
 *
 * This function returns the next filename in the directory. It should be called
 * repeatedly until it returns NULL to iterate through all directory entries.
 * The returned pointer is valid only until the next call to this function or
 * until the directory is closed.
 *
 * Note: The returned filenames include "." and ".." entries which should typically
 * be skipped by the caller.
 *
 * \param dir_handle pointer to directory handle returned by plat_os_abs_open_dir().
 *
 * \return pointer to filename (null-terminated string) on success, NULL when no
 *         more entries.
 */
uint8_t *plat_os_abs_read_dir(void *dir_handle);

/**
 * Close a previously opened directory.
 *
 * This function closes a directory handle and releases associated resources.
 * After calling this function, the directory handle should not be used again.
 *
 * \param dir_handle pointer to directory handle returned by plat_os_abs_open_dir()
 */
void plat_os_abs_close_dir(void *dir_handle);

/**
 * Get the size of a file in bytes.
 *
 * This function queries the filesystem to determine the actual size of a file.
 * It is used to allocate appropriately sized buffers before reading blob data.
 *
 * \param phdl pointer to the session handle
 * \param nvm_fname pointer to the file path (null-terminated string)
 *
 * \return file size in bytes, or 0 if file doesn't exist or on error
 */
uint32_t plat_os_abs_storage_get_size(struct plat_os_abs_hdl *phdl,
				      uint8_t *nvm_fname);

/**
 * Truncate a file to a specified size.
 *
 * This function resizes a file to the specified size. If the file is larger than
 * the specified size, the extra data is discarded. If the file is smaller, it may
 * be extended (behavior is platform-dependent).
 *
 * \param phdl pointer to the session handle
 * \param nvm_fname pointer to the file path (null-terminated string)
 * \param size new size in bytes for the file
 *
 * \return PLAT_SUCCESS on success, PLAT_FAILURE on error
 */
uint32_t plat_os_abs_storage_truncate(struct plat_os_abs_hdl *phdl,
				      uint8_t *nvm_fname,
				      uint32_t size);

/**
 * Delete a file from storage.
 *
 * This function permanently removes a file from the filesystem.
 * If the file does not exist, the function may return an error or success
 * depending on the platform implementation.
 *
 * \param phdl pointer to the session handle
 * \param filename pointer to the file path to delete (null-terminated string)
 *
 * \return PLAT_SUCCESS on success
 *         PLAT_FAILURE on general error
 *         PLAT_ERR_NO_SUCH_FILE_DIR if file doesn't exist
 */
uint32_t plat_os_abs_storage_delete(struct plat_os_abs_hdl *phdl,
				    uint8_t *filename);
#endif
/** @} end of porting guide */
#endif
