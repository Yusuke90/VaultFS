#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>

#include "crypto.h"
#include "file_crypto.h"

int main(void){
    unsigned char dek[KEY_SIZE] = {0};

    const unsigned char message[] = "Hello Mark";
    size_t message_len = sizeof(message) - 1;

    unsigned char *encrypted = NULL;
    unsigned char *decrypted = NULL;

    size_t encrypted_len = 0;
    size_t decrypted_len = 0;

    int result = 1;

    if(generate_key(dek) != 0){
        goto cleanup;
    }

    // Test 1: Encryption
    if(encrypt_file_contents(
        message, message_len, dek,
        &encrypted, &encrypted_len
    ) != 0){
        printf("Encryption failed\n");
        goto cleanup;
    }

    printf("Encryption passed\n");
    printf("Original size: %zu\n", message_len);
    printf("Encrypted size: %zu\n", encrypted_len);

    if(encrypted_len != FILE_HEADER_SIZE + message_len){
        printf("Size test failed\n");
        goto cleanup;
    }

    // Test 2: Decryption
    if(decrypt_file_contents(
        encrypted, encrypted_len, dek,
        &decrypted, &decrypted_len
    ) != 0){
        printf("Decryption failed\n");
        goto cleanup;
    }

    if(decrypted_len != message_len ||
       memcmp(message, decrypted, message_len) != 0){
        printf("Content mismatch\n");
        goto cleanup;
    }

    printf("Decryption passed\n");
    printf("Recovered: %.*s\n", (int)decrypted_len, decrypted);

    OPENSSL_cleanse(decrypted, decrypted_len);
    free(decrypted);
    decrypted = NULL;

    // Test 3: Tampered ciphertext
    encrypted[FILE_HEADER_SIZE] ^= 0x01;

    if(decrypt_file_contents(
        encrypted, encrypted_len, dek,
        &decrypted, &decrypted_len
    ) != -1){
        printf("Tamper detection failed\n");
        goto cleanup;
    }

    printf("Tamper detection passed\n");

    free(encrypted);
    encrypted = NULL;

    // Test 4: Empty file
    if(encrypt_file_contents(
        NULL, 0, dek,
        &encrypted, &encrypted_len
    ) != 0 || encrypted_len != FILE_HEADER_SIZE){
        printf("Empty file encryption failed\n");
        goto cleanup;
    }

    if(decrypt_file_contents(
        encrypted, encrypted_len, dek,
        &decrypted, &decrypted_len
    ) != 0 || decrypted_len != 0){
        printf("Empty file decryption failed\n");
        goto cleanup;
    }

    printf("Empty file test passed\n");
    printf("All tests passed!\n");

    result = 0;

cleanup:
    OPENSSL_cleanse(dek, sizeof(dek));

    if(decrypted != NULL){
        OPENSSL_cleanse(decrypted, decrypted_len);
        free(decrypted);
    }

    free(encrypted);

    return result;
}
