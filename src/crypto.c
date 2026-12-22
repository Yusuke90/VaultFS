#include "crypto.h"

#include <openssl/rand.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/crypto.h>

int generate_key(unsigned char *key){
    int res= RAND_priv_bytes(key,KEY_SIZE);
    if(res!=1){
       return -1;
    }
    return 0;
}

int generate_nonce(unsigned char *nonce){
    int res= RAND_bytes(nonce,NONCE_SIZE);
    if(res!=1){
       return -1;   
    }
    return 0;
}

int generate_salt(unsigned char *salt){
    int res=RAND_bytes(salt,SALT_SIZE);
    if(res!=1){
        return -1;
    }
    return 0;
}

int vault_encrypt(const unsigned char *plaintext,int plaintext_len,
                  const unsigned char *key,const unsigned char *nonce,
                  unsigned char *ciphertext,unsigned char *tag){
    int len=0;
    int ciphertext_len=0;
    EVP_CIPHER_CTX *ctx= EVP_CIPHER_CTX_new(); //maintain a save state for the duration of encryption process
    if(ctx==NULL){ //if memory allocation fails and ctx is still NULL then terminate
        return -1;
    }
    if(EVP_EncryptInit_ex(ctx,EVP_aes_256_gcm(),NULL,key,nonce) !=1){ //initialises the save state including the encryption protocol the key and nonce 
        EVP_CIPHER_CTX_free(ctx); 
        return -1;
    }
    if(EVP_EncryptUpdate(ctx,ciphertext,&len,plaintext,plaintext_len) !=1){ //where the actual encryption of plaintext happens it then updates len to number of bytes encrypted 
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    ciphertext_len=len;
    if(EVP_EncryptFinal_ex(ctx,ciphertext+ciphertext_len,&len)!=1){// to note the end of encryption takes it directly to the end of eiphertext
        //using +ciphertext_len
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    ciphertext_len+=len;
    if(EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_AEAD_GET_TAG,TAG_SIZE,tag)!=1){ //this authenticates teh encryption GCM is particuarly used for its
        // ability to authenticate and encrypt in AES
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    EVP_CIPHER_CTX_free(ctx); //frees the save state 
    return ciphertext_len;

}

int vault_decrypt(const unsigned char *ciphertext,int ciphertext_len,
                  const unsigned char *key,const unsigned char *nonce,
                  const unsigned char *tag,unsigned char *plaintext){
    int len=0;
    int plaintext_len=0;
    EVP_CIPHER_CTX *ctx=EVP_CIPHER_CTX_new();
    if(ctx==NULL){
        return -1;
    }
    if(EVP_DecryptInit_ex(ctx,EVP_aes_256_gcm(),NULL,key,nonce)!=1){
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    if(EVP_DecryptUpdate(ctx,plaintext,&len,ciphertext,ciphertext_len)!=1){
        OPENSSL_cleanse(plaintext,ciphertext_len);
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    plaintext_len=len;
    if(EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_AEAD_SET_TAG,TAG_SIZE,(void *)tag)!=1){
        OPENSSL_cleanse(plaintext,plaintext_len);
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    if(EVP_DecryptFinal_ex(ctx,plaintext+plaintext_len,&len)!=1){
        OPENSSL_cleanse(plaintext,plaintext_len);
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    plaintext_len+=len;
    EVP_CIPHER_CTX_free(ctx);
    return plaintext_len;
    
}

int derive_key(const char *password,size_t password_len,const unsigned char *salt,unsigned char *key){
    int res=EVP_PBE_scrypt(password,password_len,salt,SALT_SIZE,SCRYPT_N,SCRYPT_R,SCRYPT_P,SCRYPT_MAXMEM,key,KEY_SIZE);
    if(res!=1){
        return -1;
    }
    return 0;
}
