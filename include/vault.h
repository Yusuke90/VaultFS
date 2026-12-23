#ifndef VAULTFS_VAULT_H
#define VAULTFS_VAULT_H

#include "crypto.h"
#include <limits.h>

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
#endif 
