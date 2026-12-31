#include "utils.h"
#include <stdio.h>
#include <errno.h>
#include <stdint.h>
#include <termios.h>
#include <unistd.h>
#include <string.h>
#include <limits.h>
#include <openssl/crypto.h>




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

int read_password(const char *prompt, char *password, size_t capacity){
    if(prompt == NULL || password == NULL ||
       capacity < 3 || capacity > INT_MAX){
        return -1;
    }

    struct termios old_settings;

    // Save original terminal settings
    if(tcgetattr(STDIN_FILENO, &old_settings) == -1){
        return -1;
    }

    // Disable terminal echo
    struct termios new_settings = old_settings;
    new_settings.c_lflag &= ~ECHO;

    if(tcsetattr(STDIN_FILENO, TCSAFLUSH, &new_settings) == -1){
        return -1;
    }

    // Prompt and read password
    fprintf(stderr, "%s", prompt);
    char *res = fgets(password, (int)capacity, stdin);

    // Restore original terminal settings
    int restored = tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_settings);
    fprintf(stderr, "\n");

    if(res == NULL || restored == -1){
        OPENSSL_cleanse(password, capacity);
        return -1;
    }

    // Locate the newline character
    char *newline = strchr(password, '\n');

    // Reject excessively long or empty passwords
    if(newline == NULL || newline == password){
        OPENSSL_cleanse(password, capacity);
        return -1;
    }

    // Replace newline with null terminator
    *newline = '\0';

    return 0;
}
