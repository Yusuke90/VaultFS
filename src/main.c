#define _FILE_OFFSET_BITS 64

#include "operations.h"
#include "utils.h"

#include <stdio.h>
#include <stdlib.h>

int main(int argc, char *argv[])
{
    if(argc<3){
        fprintf(stderr,"Usage: %s <storage> <mountpoint> [options]\n",argv[0]);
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
