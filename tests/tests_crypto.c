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
    if(r2==-1){
        ERR_print_errors_fp(stderr);
        return 1;
    }
    printf("%s \n",plaintext);
    for(int i=0;i<r2;i++){
        printf("%02x",(unsigned int)ciphertext[i]);
    }
    printf("\n");

    for(int i=0;i<TAG_SIZE;i++){
        printf("%02x",(unsigned int)tag[i]);
    }
    printf("\n");

    printf("%d %d",plaintext_len,r2);

    printf("\n");

    ciphertext[0] ^= 0x01;

    int r3=vault_decrypt(ciphertext,r2,key,nonce,tag,decrypted);
    if(r3==-1){
        ERR_print_errors_fp(stderr);
        printf("tampered \n");
        return 1;
    }
    decrypted[r3]='\0';
    printf("decrypted: %s \n",decrypted);
    for(int i=0;i<r3;i++){
        printf("%02x",(unsigned int)ciphertext[i]);
    }
    printf("\n");
    for(int i=0;i<TAG_SIZE;i++){
        printf("%02x",(unsigned int)tag[i]);
    }
    printf("\n");

    printf("%d %d",r2,r3);
    printf("\n");

    if(r3 == plaintext_len &&
   memcmp(plaintext, decrypted, plaintext_len) == 0){
    printf("Decryption successful!\n");
}
    return 0;
        
    
}
