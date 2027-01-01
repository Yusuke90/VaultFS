#include<stdio.h>
#include "utils.h"
#include <stdint.h>
#include <string.h>

int main(){
    unsigned char b1[8];
    unsigned char b2[8];
    unsigned char b3[8];
    unsigned char b4[8];
    unsigned char expected[8] = {
    0x12, 0x34, 0x56, 0x78,
    0x9A, 0xBC, 0xDE, 0xF0
    };
    uint64_t n1=0x0000000000000000ULL;
    uint64_t n2=0x123456789ABCDEF0ULL;
    uint64_t n3=0xFFFFFFFFFFFFFFFFULL;    
    uint64_t n4=0x0000000100000000ULL;

    write_u64(b1,n1);
    write_u64(b2,n2);
    write_u64(b3,n3);
    write_u64(b4,n4);

    if(read_u64(b1)!=n1){
        printf("n1 failed\n");
        return 1;
    }
    printf("n1 passed\n");
    if(read_u64(b2)!=n2){
        printf("n2 failed\n");
        return 1;
    }
    if(memcmp(b2, expected, 8)!=0){
    printf("Byte ordering failed\n");
    return 1;
    }
    printf("Byte ordering passed\n");
    printf("n2 passed\n");
    if(read_u64(b3)!=n3){
        printf("n3 failed\n");
        return 1;     
    }
    printf("n3 passed\n");
    if(read_u64(b4)!=n4){
        printf("n4 failed\n");
        return 1;
    }
    printf("n4 passed\n");
    return 0;
}
