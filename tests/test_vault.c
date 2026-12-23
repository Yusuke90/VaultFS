#include <stdio.h>
#include <string.h>
#include "vault.h"

int main(void){
    VaultMetadata metadata = {0};
    VaultContext context = {0};

    const char password[] = "TestPassword123";
    const char wrong_password[] = "TestPassword124";
    
    if(vault_init(&metadata,password,strlen(password))!=0){
        printf("wrong password\n");
        return 1;
    }
    printf("correct password\n");
    
    if(vault_unlock(&metadata,&context,password,strlen(password))!=0){
        printf("unable to unlock vault\n");
        return 1;
    }
    printf("vault unlocked\n");
    
    if(context.unlocked!=1){
        printf("context update failed\n");
        return 1;
    }

    if(vault_lock(&context)!=0){
        printf("unable to lock vault\n");
        return 1;
    }
    printf("vault locked\n");

    if(context.unlocked!=0){
        printf("context update failed \n");
        return 1; 
    }
    unsigned char zero_key[KEY_SIZE] = {0};

    if(memcmp(context.dek, zero_key, KEY_SIZE) != 0){
        printf("DEK cleanup failed\n");
        return 1;
    }
    
    // Test 4: Incorrect password
    if(vault_unlock(&metadata, &context, wrong_password,
                    strlen(wrong_password)) != -1){
        printf("Incorrect password test failed\n");
        return 1;
    }

    if(context.unlocked != 0 ||
       memcmp(context.dek, zero_key, KEY_SIZE) != 0){
        printf("Vault security cleanup failed\n");
        return 1;
    }

    printf("Incorrect password rejected successfully\n");

    // Test 5: Tampered metadata
    metadata.encrypted_dek[0] ^= 0x01;

    if(vault_unlock(&metadata, &context, password,
                    strlen(password)) != -1){
        printf("Tamper detection failed\n");
        return 1;
    }

    if(context.unlocked != 0 ||
       memcmp(context.dek, zero_key, KEY_SIZE) != 0){
        printf("Vault security cleanup failed after tampering\n");
        return 1;
    }

    printf("Tampered metadata rejected successfully\n");
    printf("All tests passed!\n");

    return 0;
}
