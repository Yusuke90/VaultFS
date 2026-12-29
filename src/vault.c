#include "vault.h"
#include <openssl/crypto.h>
#include "utils.h"
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>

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

int vault_serialize_metadata(const VaultMetadata *metadata,unsigned char *buffer){
    if(metadata==NULL || buffer==NULL){
        return -1;
    }
    memcpy(buffer,VAULT_MAGIC,4);
    write_u32(buffer+4,VAULT_VERSION);
    write_u64(buffer+8,SCRYPT_N);
    write_u32(buffer+16,SCRYPT_R);
    write_u32(buffer+20,SCRYPT_P);
    memcpy(buffer+24,metadata->salt,SALT_SIZE);
    memcpy(buffer+40,metadata->nonce,NONCE_SIZE);
    memcpy(buffer+52,metadata->encrypted_dek,KEY_SIZE);
    memcpy(buffer+84,metadata->tag,TAG_SIZE);
    return 0;
}

int vault_deserialize_metadata(
    const unsigned char *buffer,
    size_t buffer_len,
    VaultMetadata *metadata
){
    if(metadata==NULL || buffer==NULL){
        return -1;
    }
    if(buffer_len!=VAULT_METADATA_SIZE){
        return -1;
    }
    if(memcmp(buffer,VAULT_MAGIC,4)!=0){
        return -1;
    }
    if(read_u32(buffer+4)!=VAULT_VERSION){
        return -1;
    }
    if(read_u64(buffer+8)!=SCRYPT_N || read_u32(buffer+16)!=SCRYPT_R || read_u32(buffer+20)!=SCRYPT_P){
        return -1;
    }

    memcpy(metadata->salt,buffer+24,SALT_SIZE);
    memcpy(metadata->nonce,buffer+40,NONCE_SIZE);
    memcpy(metadata->encrypted_dek,buffer+52,KEY_SIZE);
    memcpy(metadata->tag,buffer+84,TAG_SIZE);
    return 0;
}

int vault_save_metadata(
    const char *path,
    const VaultMetadata *metadata
){
    int result=-1;
    if(path==NULL || metadata==NULL){
        return -1;
    }

    unsigned char buffer[VAULT_METADATA_SIZE];

    if(vault_serialize_metadata(metadata,buffer)!=0){
        return -1;
    }

    int fd = open(path, O_WRONLY|O_CREAT|O_EXCL,0600);
    if(fd==-1){
        return -1;
    }

    size_t written=0;
    while(written<VAULT_METADATA_SIZE){
        ssize_t res=write(fd,buffer+written,VAULT_METADATA_SIZE-written);
        if(res==-1 || res==0){
            if(res==-1 && errno==EINTR){
                continue;
            }
            goto cleanup;
        }
        written+=res;
    }

    if(fsync(fd)!=0){
        goto cleanup;
    }
    result=0;
cleanup:
    if(close(fd)!=0){
        result=-1;
    }
    if(result==-1){
       unlink(path);
    } 
    return result;
}

int vault_load_metadata(
    const char *path,
    VaultMetadata *metadata
){
    int result=-1;
    if(path==NULL || metadata==NULL){
        return -1;
    }
    unsigned char buffer[VAULT_METADATA_SIZE];
    int fd=open(path,O_RDONLY);
    if(fd==-1){
        return -1;
    }
    size_t red=0;
    while(red<VAULT_METADATA_SIZE){
        ssize_t res=read(fd,buffer+red,VAULT_METADATA_SIZE-red);
        if(res==-1 || res==0){
            if(res==-1 && errno==EINTR){
                continue;
            }
            goto cleanup;
        }
        red+=res;
    }
    unsigned char extra;
    ssize_t res;
    do{
        res=read(fd,&extra,1);
    }while(res==-1 && errno==EINTR);

    if(res!=0){
        goto cleanup;
    }
    result=0;
cleanup:
    if(close(fd) != 0){
        result = -1;
    }

    if(result == -1){
        return -1;
    }

    return vault_deserialize_metadata(
        buffer,
        VAULT_METADATA_SIZE,
        metadata
    );
}   
