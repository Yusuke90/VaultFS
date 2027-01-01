#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <openssl/crypto.h>

#include "crypto.h"
#include "file_crypto.h"

int main(void){
    const char *path = "tests/temp/encrypted_test.bin";

    unsigned char dek[KEY_SIZE] = {0};
    unsigned char *output = NULL;

    size_t output_len = 0;

    const unsigned char message[] =
        "Hello Mark! VaultFS is working.";

    size_t message_len = sizeof(message) - 1;

    int result = 1;

    if(generate_key(dek) != 0){
        goto cleanup;
    }

    // Test 1: Write encrypted contents
    if(write_encrypted_file(
        path, dek, message, message_len
    ) != 0){
        printf("Encrypted write failed\n");
        goto cleanup;
    }

    printf("Encrypted write passed\n");

    // Test 2: Read encrypted contents
    if(read_encrypted_file(
        path, dek, &output, &output_len
    ) != 0){
        printf("Encrypted read failed\n");
        goto cleanup;
    }

    if(output_len != message_len ||
       memcmp(output, message, message_len) != 0){
        printf("Content mismatch\n");
        goto cleanup;
    }

    printf("Recovered: %.*s\n", (int)output_len, output);
    printf("Encrypted read passed\n");

    OPENSSL_cleanse(output, output_len);
    free(output);
    output = NULL;

    // Test 3: Modify ciphertext directly on disk
    int fd = open(path, O_RDWR);

    if(fd == -1){
        goto cleanup;
    }

    unsigned char byte;

    if(pread(fd, &byte, 1, FILE_HEADER_SIZE) != 1){
        close(fd);
        goto cleanup;
    }

    byte ^= 0x01;

    if(pwrite(fd, &byte, 1, FILE_HEADER_SIZE) != 1){
        close(fd);
        goto cleanup;
    }

    close(fd);

    if(read_encrypted_file(
        path, dek, &output, &output_len
    ) == 0){
        printf("Tamper detection failed\n");
        goto cleanup;
    }

    printf("Disk tampering detected successfully\n");

    // Restore valid encrypted contents
    if(write_encrypted_file(
        path, dek, message, message_len
    ) != 0){
        goto cleanup;
    }

    printf("All tests passed!\n");

    result = 0;

cleanup:
    if(output != NULL){
        OPENSSL_cleanse(output, output_len);
        free(output);
    }

    OPENSSL_cleanse(dek, sizeof(dek));

    return result;
}
