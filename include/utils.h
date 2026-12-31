#ifndef VAULTFS_UTILS_H
#define VAULTFS_UTILS_H

#include <limits.h>
#include <stdint.h>
#include <unistd.h>

void write_u32(unsigned char *buffer,uint32_t val);
uint32_t read_u32(const unsigned char *buffer);
void write_u64(unsigned char *buffer,uint64_t val);
uint64_t read_u64(const unsigned char *buffer);
int read_password(const char *prompt, char *password, size_t capacity);

#endif
