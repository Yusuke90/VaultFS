#ifndef VAULTFS_CRYPTO_H
#define VAULTFS_CRYPTO_H

#include <stddef.h> 
#define KEY_SIZE 32
#define NONCE_SIZE 12
#define TAG_SIZE 16
#define SALT_SIZE 16
#define SCRYPT_N (1ULL << 17)
#define SCRYPT_R 8
#define SCRYPT_P 1
#define SCRYPT_MAXMEM (256ULL * 1024 * 1024)

int generate_key(unsigned char *key);
int generate_nonce(unsigned char *nonce);
int generate_salt(unsigned char *salt);

int vault_encrypt(const unsigned char *plaintext,int plaintext_len,
                  const unsigned char *key,const unsigned char *nonce,
                  unsigned char *ciphertext,unsigned char *tag);

int vault_decrypt(const unsigned char *ciphertext,int ciphertext_len,
                  const unsigned char *key, const unsigned char *nonce,
                  const unsigned char *tag,unsigned char *plaintext);

int derive_key(const char *password,size_t password_len,const unsigned char *salt,unsigned char *key);


#endif

