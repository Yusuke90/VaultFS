#ifndef VAULTFS_VAULT_H
#define VAULTFS_VAULT_H

#include "crypto.h"
#include <limits.h>
#define VAULT_MAGIC "VLTF"
#define VAULT_VERSION 1
#define VAULT_METADATA_SIZE 100
#include <string.h>
typedef struct {
    unsigned char salt[SALT_SIZE];
    unsigned char nonce[NONCE_SIZE];
    unsigned char encrypted_dek[KEY_SIZE];
    unsigned char tag[TAG_SIZE];
} VaultMetadata;

typedef struct {
    unsigned char dek[KEY_SIZE];
    char storage_path[PATH_MAX];
    int unlocked;
} VaultContext;



int vault_init(VaultMetadata *metadata, const char *password,size_t password_len);
int vault_unlock(const VaultMetadata *metadata,
                 VaultContext *context,
                 const char *password,
                 size_t password_len);
int vault_lock(VaultContext *context);
int vault_serialize_metadata(const VaultMetadata *metadata,unsigned char *buffer);
int vault_deserialize_metadata(
    const unsigned char *buffer,
    size_t buffer_len,
    VaultMetadata *metadata
);

int vault_save_metadata(
    const char *path,
    const VaultMetadata *metadata
);

int vault_load_metadata(
    const char *path,
    VaultMetadata *metadata
);  
#endif 
