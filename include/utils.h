#ifndef VAULTFS_UTILS_H
#define VAULTFS_UTILS_H

#include <limits.h>

extern char storage_path[PATH_MAX];

int vault_fullpath(char *fullpath, const char *path);

#endif
