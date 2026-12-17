#define FUSE_USE_VERSION 31
#define _FILE_OFFSET_BITS 64

#include <fuse3/fuse.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <dirent.h>
#include <sys/stat.h>
#include <limits.h>

static char storage_path[PATH_MAX];

static int vault_fullpath(char *fullpath,const char *path){
    int n = snprintf(fullpath,PATH_MAX,"%s%s",storage_path,path);
    if(n >= PATH_MAX){
        return -ENAMETOOLONG;
    }
    return 0;
}

static struct fuse_operations vault_operations = {
    .getattr = vault_getattr,
    .readdir = vault_readdir,
};

int main(int argc, char *argv[])
{
    if(argc<3){
        printf("not enough arguments");
        return 1;
    }
    if(realpath(argv[1],storage_path)==NULL){
        perror("failure to resolve storage path");
        return 1;
    }
    argc--;
    for(int i=1;i<=argc;i++){
        argv[i]=argv[i+1];
    }
    return fuse_main(argc, argv, &vault_operations, NULL);
}