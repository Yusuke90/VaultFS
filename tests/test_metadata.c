#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <openssl/err.h>

#include "vault.h"
#include "utils.h"
#include "crypto.h"

int main(void){
    VaultMetadata original = {0};
    VaultMetadata recovered = {0};
    VaultContext context = {0};

    unsigned char buffer[VAULT_METADATA_SIZE];
    const char password[] = "TestPassword123";

    // Test 1: Vault initialisation
    if(vault_init(&original, password, strlen(password)) != 0){
        printf("[FAIL] Vault initialisation\n");
        ERR_print_errors_fp(stderr);
        return 1;
    }

    printf("[PASS] Vault initialisation\n");

    // Test 2: Serialisation
    if(vault_serialize_metadata(&original, buffer) != 0){
        printf("[FAIL] Metadata serialisation\n");
        return 1;
    }

    printf("[PASS] Metadata serialisation\n");

    // Test 3: Deserialisation
    if(vault_deserialize_metadata(buffer, sizeof(buffer),
                                  &recovered) != 0){
        printf("[FAIL] Metadata deserialisation\n");
        return 1;
    }

    printf("[PASS] Metadata deserialisation\n");

    // Test 4: Verify recovered metadata
    if(memcmp(original.salt, recovered.salt, SALT_SIZE) != 0 ||
       memcmp(original.nonce, recovered.nonce, NONCE_SIZE) != 0 ||
       memcmp(original.encrypted_dek, recovered.encrypted_dek,
              KEY_SIZE) != 0 ||
       memcmp(original.tag, recovered.tag, TAG_SIZE) != 0){

        printf("[FAIL] Metadata mismatch\n");
        return 1;
    }

    printf("[PASS] Metadata round-trip verification\n");

    // Test 5: Invalid magic number
    buffer[0] ^= 0x01;

    if(vault_deserialize_metadata(buffer, sizeof(buffer),
                                  &recovered) != -1){
        printf("[FAIL] Invalid magic accepted\n");
        return 1;
    }

    buffer[0] ^= 0x01;
    printf("[PASS] Invalid magic rejected\n");

    // Test 6: Invalid version
    write_u32(buffer + 4, VAULT_VERSION + 1);

    if(vault_deserialize_metadata(buffer, sizeof(buffer),
                                  &recovered) != -1){
        printf("[FAIL] Invalid version accepted\n");
        return 1;
    }

    write_u32(buffer + 4, VAULT_VERSION);
    printf("[PASS] Invalid version rejected\n");

    // Test 7: Invalid scrypt N
    write_u64(buffer + 8, UINT64_MAX);

    if(vault_deserialize_metadata(buffer, sizeof(buffer),
                                  &recovered) != -1){
        printf("[FAIL] Invalid scrypt N accepted\n");
        return 1;
    }

    write_u64(buffer + 8, SCRYPT_N);
    printf("[PASS] Invalid scrypt N rejected\n");

    // Test 8: Invalid scrypt r
    write_u32(buffer + 16, SCRYPT_R + 1);

    if(vault_deserialize_metadata(buffer, sizeof(buffer),
                                  &recovered) != -1){
        printf("[FAIL] Invalid scrypt r accepted\n");
        return 1;
    }

    write_u32(buffer + 16, SCRYPT_R);
    printf("[PASS] Invalid scrypt r rejected\n");

    // Test 9: Invalid scrypt p
    write_u32(buffer + 20, SCRYPT_P + 1);

    if(vault_deserialize_metadata(buffer, sizeof(buffer),
                                  &recovered) != -1){
        printf("[FAIL] Invalid scrypt p accepted\n");
        return 1;
    }

    write_u32(buffer + 20, SCRYPT_P);
    printf("[PASS] Invalid scrypt p rejected\n");

    // Test 10: Truncated metadata
    if(vault_deserialize_metadata(buffer, sizeof(buffer) - 1,
                                  &recovered) != -1){
        printf("[FAIL] Truncated metadata accepted\n");
        return 1;
    }

    printf("[PASS] Truncated metadata rejected\n");

    // Test 11: NULL pointer handling
    if(vault_deserialize_metadata(NULL, sizeof(buffer),
                                  &recovered) != -1 ||
       vault_deserialize_metadata(buffer, sizeof(buffer),
                                  NULL) != -1 ||
       vault_serialize_metadata(NULL, buffer) != -1 ||
       vault_serialize_metadata(&original, NULL) != -1){

        printf("[FAIL] NULL pointer handling\n");
        return 1;
    }

    printf("[PASS] NULL pointer handling\n");

    // Test 12: Unlock using recovered metadata
    if(vault_unlock(&recovered, &context,
                    password, strlen(password)) != 0 ||
       context.unlocked != 1){

        printf("[FAIL] Unlock using recovered metadata\n");
        return 1;
    }

    printf("[PASS] Unlock using recovered metadata\n");

    if(vault_lock(&context) != 0){
        printf("[FAIL] Vault locking\n");
        return 1;
    }

    // Test 13: Tampered encrypted DEK
    buffer[52] ^= 0x01;

    if(vault_deserialize_metadata(buffer, sizeof(buffer),
                                  &recovered) != 0){
        printf("[FAIL] Unexpected deserialisation failure\n");
        return 1;
    }

    if(vault_unlock(&recovered, &context,
                    password, strlen(password)) != -1 ||
       context.unlocked != 0){

        printf("[FAIL] Tampered DEK accepted\n");
        return 1;
    }

    printf("[PASS] Tampered DEK rejected\n");

    printf("\nAll metadata tests passed!\n");

    return 0;
}
