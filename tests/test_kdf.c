#include <stdio.h>
#include <string.h>
#include <openssl/err.h>
#include "crypto.h"

int main(void){
    const char password1[] = "TestPassword123";
    const char password2[] = "TestPassword124";

    unsigned char salt1[SALT_SIZE];
    unsigned char salt2[SALT_SIZE];

    unsigned char key1[KEY_SIZE];
    unsigned char key2[KEY_SIZE];
    unsigned char key3[KEY_SIZE];
    unsigned char key4[KEY_SIZE];
    
    int r5=generate_salt(salt1);
    if(r5!=0){
        return -1;
    }

    int r6=generate_salt(salt2);
    if(r6!=0){
        return -1;
    }

    int r7=derive_key(password1,sizeof(password1)-1,salt1,key1);
    if(r7!=0){
        return -1;
    }

    int r8=derive_key(password1,sizeof(password1)-1,salt1,key2);
    if(r8!=0){
        return -1;
    }

    int r9=derive_key(password1,sizeof(password1)-1,salt2,key3);
    if(r9!=0){
        return -1;
    }

    int r10=derive_key(password2,sizeof(password2)-1,salt1,key4);
    if(r10!=0){
        return -1;
    }

    if(memcmp(key1,key2,KEY_SIZE)!=0){
        printf("key 1 key 2 failed \n");
        return -1;
    }
    printf("key 1 key 2 passed \n");

    if(memcmp(key1,key3,KEY_SIZE)==0){
        printf("key 1 key 3 failed\n");
        return -1;
    }
    printf("key 1 key 3 passed\n");

    if(memcmp(key1,key4,KEY_SIZE)==0){
        printf("key 1 key 4 failed\n");
        return -1;
    }
    printf("key 1 key 4 passed\n");

    return 0;
}
