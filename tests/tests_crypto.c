#include <stdio.h>
#include "crypto.h"
#include <openssl/err.h>
#include <string.h>

int main(void){
    unsigned char key[KEY_SIZE];
    unsigned char nonce[NONCE_SIZE];
    const unsigned char plaintext[] = "Hello Mark";

    int plaintext_len = sizeof(plaintext)-1;
    unsigned char ciphertext[sizeof(plaintext)+16];
    unsigned char tag[TAG_SIZE];
    
    unsigned char decrypted[sizeof(plaintext)];

    int r=generate_key(key);
    if(r!=0){
        ERR_print_errors_fp(stderr);
        return 1;
    }

    int r1=generate_nonce(nonce);
    if(r1!=0){
        ERR_print_errors_fp(stderr);
        return 1;
    }
    
    int r2=vault_encrypt(plaintext,plaintext_len,key,nonce,ciphertext,tag);
    if(r2 != plaintext_len){
        fprintf(stderr, "Unexpected encryption result\n");
        return 1;
    }

    int r3 = vault_decrypt(ciphertext, r2, key, nonce, tag, decrypted);
    if(r3 != plaintext_len || memcmp(plaintext, decrypted, plaintext_len) != 0){
        fprintf(stderr, "Decryption mismatch\n");
        return 1;
    }
    puts("Round trip passed");

    ciphertext[0] ^= 0x01;
    if(vault_decrypt(ciphertext, r2, key, nonce, tag, decrypted) != -1){
        fprintf(stderr, "Modified ciphertext accepted\n");
        return 1;
    }
    puts("Tamper rejection passed");
    return 0;
}
