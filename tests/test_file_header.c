#include <stdio.h>
#include <string.h>
#include "file_crypto.h"
#include "utils.h"

int main(void){
    VaultFileHeader input = {0};
    VaultFileHeader output = {0};

    unsigned char buffer[FILE_HEADER_SIZE] = {0};
    unsigned char larger[FILE_HEADER_SIZE + 10] = {0};

    // Populate test data
    memset(input.nonce, 0xAB, NONCE_SIZE);
    memset(input.tag, 0xCD, TAG_SIZE);

    // Test 1: Round-trip serialization
    if(serialize_file_header(&input, buffer) != 0){
        printf("Serialization failed\n");
        return 1;
    }

    if(deserialize_file_header(buffer, sizeof(buffer), &output) != 0){
        printf("Deserialization failed\n");
        return 1;
    }

    if(memcmp(input.nonce, output.nonce, NONCE_SIZE) != 0 ||
       memcmp(input.tag, output.tag, TAG_SIZE) != 0){
        printf("Round-trip test failed\n");
        return 1;
    }

    printf("Round-trip test passed\n");

    // Test 2: Invalid magic
    buffer[0] ^= 0x01;

    if(deserialize_file_header(buffer, sizeof(buffer), &output) != -1){
        printf("Invalid magic test failed\n");
        return 1;
    }

    buffer[0] ^= 0x01;
    printf("Invalid magic test passed\n");

    // Test 3: Invalid version
    write_u32(buffer + 4, 999);

    if(deserialize_file_header(buffer, sizeof(buffer), &output) != -1){
        printf("Invalid version test failed\n");
        return 1;
    }

    write_u32(buffer + 4, FILE_VERSION);
    printf("Invalid version test passed\n");

    // Test 4: Truncated header
    if(deserialize_file_header(buffer, FILE_HEADER_SIZE - 1, &output) != -1){
        printf("Truncated header test failed\n");
        return 1;
    }

    printf("Truncated header test passed\n");

    // Test 5: Larger buffer
    memcpy(larger, buffer, FILE_HEADER_SIZE);

    if(deserialize_file_header(larger, sizeof(larger), &output) != 0){
        printf("Larger buffer test failed\n");
        return 1;
    }

    printf("Larger buffer test passed\n");

    // Test 6: NULL pointer handling
    if(serialize_file_header(NULL, buffer) != -1 ||
       serialize_file_header(&input, NULL) != -1 ||
       deserialize_file_header(NULL, sizeof(buffer), &output) != -1 ||
       deserialize_file_header(buffer, sizeof(buffer), NULL) != -1){
        printf("NULL pointer test failed\n");
        return 1;
    }

    printf("NULL pointer test passed\n");
    printf("All tests passed!\n");

    return 0;
}
