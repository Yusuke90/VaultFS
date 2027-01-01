#define _GNU_SOURCE
#include "file_crypto.h"
#include "crypto.h"
#include "utils.h"
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <sys/stat.h>
#include <stdio.h>
#define MAX_PLAINTEXT_SIZE (64ULL * 1024 * 1024)

int serialize_file_header(
    const VaultFileHeader *header,
    unsigned char *buffer
){
    if(header==NULL || buffer==NULL){
        return -1;
    }
    
    size_t n=sizeof(FILE_MAGIC)-1;
    memcpy(buffer,FILE_MAGIC,n);

    write_u32(buffer+n,FILE_VERSION);
 
    memcpy(buffer+n+4,header->nonce,NONCE_SIZE);

    memcpy(buffer+n+4+NONCE_SIZE,header->tag,TAG_SIZE);

    return 0;
}

int deserialize_file_header(
    const unsigned char *buffer,
    size_t buffer_len,
    VaultFileHeader *header
){
    if(header==NULL || buffer==NULL || buffer_len<FILE_HEADER_SIZE){
        return -1;
    }

    size_t n=sizeof(FILE_MAGIC)-1;
    if(memcmp(buffer,FILE_MAGIC,n)!=0){
        printf("MAGIC mismatch");
        return -1;
    }

    if(read_u32(buffer+n)!=FILE_VERSION){
        printf("VERSION mismatch");
        return -1;
    }

    memcpy(header->nonce,buffer+n+4,NONCE_SIZE);

    memcpy(header->tag,buffer+n+4+NONCE_SIZE,TAG_SIZE);

    return 0;
}

int encrypt_file_contents(
    const unsigned char *plaintext,
    size_t plaintext_len,
    const unsigned char *dek,
    unsigned char **encrypted,
    size_t *encrypted_len
){
    if(encrypted == NULL || encrypted_len == NULL){
        return -1;
    }

    *encrypted = NULL;
    *encrypted_len = 0;

    if(dek == NULL || (plaintext == NULL && plaintext_len != 0)){
        return -1;
    }

    if(plaintext_len > INT_MAX ||
       plaintext_len > SIZE_MAX - FILE_HEADER_SIZE){
        return -1;
    }

    size_t total_size = FILE_HEADER_SIZE + plaintext_len;

    unsigned char *buffer = malloc(total_size);

    if(buffer == NULL){
        return -1;
    }

    VaultFileHeader header = {0};

    if(generate_nonce(header.nonce) != 0){
        goto cleanup;
    }

    int len = vault_encrypt(
        plaintext_len ? plaintext : (const unsigned char *)"",
        (int)plaintext_len,
        dek,
        header.nonce,
        buffer + FILE_HEADER_SIZE,
        header.tag
    );

    if(len != (int)plaintext_len){
        goto cleanup;
    }

    if(serialize_file_header(&header, buffer) != 0){
        goto cleanup;
    }

    *encrypted = buffer;
    *encrypted_len = total_size;

    return 0;

cleanup:
    free(buffer);
    return -1;
}

int decrypt_file_contents(
    const unsigned char *encrypted,
    size_t encrypted_len,
    const unsigned char *dek,
    unsigned char **plaintext,
    size_t *plaintext_len
){
    if(plaintext == NULL || plaintext_len == NULL){
        return -1;
    }

    *plaintext = NULL;
    *plaintext_len = 0;

    if(encrypted == NULL || dek == NULL){
        return -1;
    }

    if(encrypted_len < FILE_HEADER_SIZE){
        return -1;
    }

    VaultFileHeader header = {0};

    if(deserialize_file_header(
        encrypted,
        encrypted_len,
        &header
    ) != 0){
        return -1;
    }

    size_t ciphertext_len = encrypted_len - FILE_HEADER_SIZE;

    if(ciphertext_len > INT_MAX){
        return -1;
    }

    // Allocate at least one byte for empty files
    unsigned char *buffer = malloc(ciphertext_len ? ciphertext_len : 1);

    if(buffer == NULL){
        return -1;
    }

    int len = vault_decrypt(
        encrypted + FILE_HEADER_SIZE,
        (int)ciphertext_len,
        dek,
        header.nonce,
        header.tag,
        buffer
    );

    if(len != (int)ciphertext_len){
        OPENSSL_cleanse(buffer, ciphertext_len);
        free(buffer);
        return -1;
    }

    *plaintext = buffer;
    *plaintext_len = ciphertext_len;

    return 0;
}

int read_encrypted_file(
    const char *path,
    const unsigned char *dek,
    unsigned char **plaintext,
    size_t *plaintext_len
){
    if(plaintext == NULL || plaintext_len == NULL){
        return -EINVAL;
    }

    *plaintext = NULL;
    *plaintext_len = 0;

    if(path == NULL || dek == NULL){
        return -EINVAL;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);

    if(fd == -1){
        return -errno;
    }

    int result = -EIO;
    unsigned char *buffer = NULL;

    struct stat st;

    if(fstat(fd, &st) == -1){
        result = -errno;
        goto cleanup;
    }

    if(!S_ISREG(st.st_mode)){
        result = -EINVAL;
        goto cleanup;
    }

    if(st.st_size < FILE_HEADER_SIZE){
        goto cleanup;
    }

    if((uint64_t)st.st_size >
       MAX_PLAINTEXT_SIZE + FILE_HEADER_SIZE){
        result = -EFBIG;
        goto cleanup;
    }

    size_t file_size = (size_t)st.st_size;

    buffer = malloc(file_size);

    if(buffer == NULL){
        result = -ENOMEM;
        goto cleanup;
    }

    size_t total = 0;

    while(total < file_size){
        ssize_t res = read(
            fd,
            buffer + total,
            file_size - total
        );

        if(res == -1){
            if(errno == EINTR){
                continue;
            }

            result = -errno;
            goto cleanup;
        }

        if(res == 0){
            goto cleanup;
        }

        total += (size_t)res;
    }

    if(decrypt_file_contents(
        buffer,
        file_size,
        dek,
        plaintext,
        plaintext_len
    ) != 0){
        goto cleanup;
    }

    result = 0;

cleanup:
    free(buffer);

    if(close(fd) == -1 && result == 0){
        result = -errno;

        OPENSSL_cleanse(*plaintext, *plaintext_len);
        free(*plaintext);

        *plaintext = NULL;
        *plaintext_len = 0;
    }

    return result;
}

int write_encrypted_file(
    const char *path,
    const unsigned char *dek,
    const unsigned char *plaintext,
    size_t plaintext_len
){
    if(path == NULL || dek == NULL ||
       (plaintext == NULL && plaintext_len != 0)){
        return -EINVAL;
    }

    if(plaintext_len > MAX_PLAINTEXT_SIZE){
        return -EFBIG;
    }

    unsigned char *encrypted = NULL;
    size_t encrypted_len = 0;

    if(encrypt_file_contents(
        plaintext,
        plaintext_len,
        dek,
        &encrypted,
        &encrypted_len
    ) != 0){
        return -EIO;
    }

    char temp_path[PATH_MAX];

    /* Keep the temporary basename independent of the destination length. */
    const char *slash = strrchr(path, '/');
    size_t prefix = slash ? (size_t)(slash - path) + 1 : 0;
    const char pattern[] = ".vfs-XXXXXX";
    if(prefix > sizeof(temp_path) - sizeof(pattern)){
        free(encrypted);
        return -ENAMETOOLONG;
    }
    memcpy(temp_path, path, prefix);
    memcpy(temp_path + prefix, pattern, sizeof(pattern));

    int fd = mkostemp(temp_path, O_CLOEXEC);

    if(fd == -1){
        int err = -errno;
        free(encrypted);
        return err;
    }

    int result = -EIO;
    size_t written = 0;

    while(written < encrypted_len){
        ssize_t res = write(
            fd,
            encrypted + written,
            encrypted_len - written
        );

        if(res == -1){
            if(errno == EINTR){
                continue;
            }

            result = -errno;
            goto cleanup;
        }

        if(res == 0){
            goto cleanup;
        }

        written += (size_t)res;
    }

    if(fsync(fd) == -1){
        result = -errno;
        goto cleanup;
    }

    if(close(fd) == -1){
        result = -errno;
        fd = -1;
        goto cleanup;
    }

    fd = -1;

    if(rename(temp_path, path) == -1){
        result = -errno;
        goto cleanup;
    }

    result = 0;

cleanup:
    if(fd != -1){
        close(fd);
    }

    if(result != 0){
        unlink(temp_path);
    }

    free(encrypted);

    return result;
}
