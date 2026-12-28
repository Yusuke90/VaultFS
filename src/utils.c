#include "utils.h"
#include <stdio.h>
#include <errno.h>
#include <stdint.h>

char storage_path[PATH_MAX];

int vault_fullpath(char *fullpath,const char *path){
    int n = snprintf(fullpath,PATH_MAX,"%s%s",storage_path,path);
    if(n<0){
        return -EIO;
    }
    if(n>=PATH_MAX){
        return -ENAMETOOLONG;
    }
    return 0;
}

void write_u32(unsigned char *buffer,uint32_t value){
    buffer[0]=(value >> 24) & 0xff;
    buffer[1]=(value >> 16) & 0xff;
    buffer[2]=(value >> 8) & 0xff;
    buffer[3]=value & 0xff;
}

uint32_t read_u32(const unsigned char *buffer){
    uint32_t val=((uint32_t)buffer[0]);
    val=(val<<8) | buffer[1];
    val=(val<<8) | buffer[2];
    val=(val<<8) | buffer[3];
    return val;
    
}

void write_u64(unsigned char *buffer,uint64_t value){
    buffer[0]=(value >> 56) & 0xff;
    buffer[1]=(value >> 48) & 0xff;
    buffer[2]=(value >> 40) & 0xff;
    buffer[3]=(value >> 32) & 0xff;
    buffer[4]=(value >> 24) & 0xff;
    buffer[5]=(value >> 16) & 0xff;
    buffer[6]=(value >>  8) & 0xff;
    buffer[7]=value & 0xff;

}

uint64_t read_u64(const unsigned char *buffer){
     uint64_t val=((uint64_t)buffer[0]);
        val=(val<<8) | buffer[1];
        val=(val<<8) | buffer[2];
        val=(val<<8) | buffer[3];
        val=(val<<8) | buffer[4];
        val=(val<<8) | buffer[5];
        val=(val<<8) | buffer[6];
        val=(val<<8) | buffer[7];
        return val;

}
