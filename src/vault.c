#include "vault.h"
#include <openssl/crypto.h>


int vault_init(VaultMetadata *metadata,const char *password,size_t password_len){

    unsigned char dek[KEY_SIZE];
    unsigned char kek[KEY_SIZE];
    int result=-1;
    if(generate_key(dek)!=0){
        goto cleanup;
    } 

    if(generate_salt(metadata->salt)!=0){
        goto cleanup;
    }

    if(derive_key(password,password_len,metadata->salt,kek)!=0){
        goto cleanup;
    }

    if(generate_nonce(metadata->nonce)!=0){
        goto cleanup;
    }

    if(vault_encrypt(dek,KEY_SIZE,kek,metadata->nonce,metadata->encrypted_dek,metadata->tag)!=KEY_SIZE){
        goto cleanup;
    }

    result=0;
cleanup:
    OPENSSL_cleanse(dek, sizeof(dek));
    OPENSSL_cleanse(kek, sizeof(kek));
    return result;
}

int vault_unlock(const VaultMetadata *metadata, VaultContext *context,const char *password,size_t password_len){
    unsigned char kek[KEY_SIZE];
    int result=-1;
    context->unlocked=0;
    OPENSSL_cleanse(context->dek,KEY_SIZE);
    if(derive_key(password,password_len,metadata->salt,kek)!=0){
        goto cleanup;
    }
    if(vault_decrypt(metadata->encrypted_dek,KEY_SIZE,kek,metadata->nonce,metadata->tag,context->dek)!=KEY_SIZE){
        goto cleanup;
    }
    context->unlocked=1;
    result=0;
cleanup:
    OPENSSL_cleanse(kek, sizeof(kek));
    if(result!=0){
        OPENSSL_cleanse(context->dek,KEY_SIZE);
    }
    return result;
}

int vault_lock(VaultContext *context){
    context->unlocked=0;
    OPENSSL_cleanse(context->dek,KEY_SIZE);
    return 0;
}
