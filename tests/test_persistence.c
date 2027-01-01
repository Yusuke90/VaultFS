#include <stdio.h>
#include <string.h>
#include <openssl/err.h>

#include "vault.h"
#include "crypto.h"

#define TEST_PATH "tests/temp/metadata.bin"

int main(int argc, char *argv[]){
    VaultMetadata metadata = {0};
    VaultContext context = {0};

    const char password[] = "TestPassword123";

    if(argc != 2){
        printf("Usage: %s <init|unlock>\n", argv[0]);
        return 1;
    }

    if(strcmp(argv[1], "init") == 0){
     if(vault_init(&metadata,password,strlen(password))!=0){
            printf("vault init fail \n");
            return -1;
        }
        printf("vault init success \n");
     if(vault_save_metadata(TEST_PATH,&metadata)!=0){
            printf("couldnt saved metadata \n");
            return -1;
        }
        printf("Saved metadata \n");

        return 0;

    }
    else if(strcmp(argv[1], "unlock") == 0){
        if(vault_load_metadata(TEST_PATH,&metadata)!=0){
            printf("unable to fetch metadata \n");
            return -1;
        }
        printf("fetched metadata \n");
        if(vault_unlock(&metadata,&context,password,strlen(password))!=0){
            printf("failed to unlock vault \n");
            return -1;
        }
        if(context.unlocked!=1){
            printf("update issue\n");
            return -1;
        }
        printf("vault unlocked \n");

        if(vault_lock(&context)!=0){
            printf("couldnt lock vault");
            return -1;
        }
        printf("vault locked all pass");
        return 0;

    }
    else{
        printf("Invalid command\n");
        return 1;
    }

    return 0;
}
