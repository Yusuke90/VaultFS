#ifndef VAULTFS_FILE_CRYPTO_H
#define VAULTFS_FILE_CRYPTO_H

#define FILE_MAGIC "VFIL"
#define FILE_VERSION 1
#define FILE_HEADER_SIZE 36

#include "crypto.h"

typedef struct VaultFileHeader{
    unsigned char nonce[NONCE_SIZE];
    unsigned char tag[TAG_SIZE];
}VaultFileHeader;

int serialize_file_header(
    const VaultFileHeader *header,
    unsigned char *buffer
);

int deserialize_file_header(
    const unsigned char *buffer,
    size_t buffer_len,
    VaultFileHeader *header
);

int encrypt_file_contents(
    const unsigned char *plaintext,
    size_t plaintext_len,
    const unsigned char *dek,
    unsigned char **encrypted,
    size_t *encrypted_len
);

int decrypt_file_contents(
    const unsigned char *encrypted,
    size_t encrypted_len,
    const unsigned char *dek,
    unsigned char **plaintext,
    size_t *plaintext_len
);

int read_encrypted_file(
    const char *path,
    const unsigned char *dek,
    unsigned char **plaintext,
    size_t *plaintext_len
);

int write_encrypted_file(
    const char *path,
    const unsigned char *dek,
    const unsigned char *plaintext,
    size_t plaintext_len
);

#endif

