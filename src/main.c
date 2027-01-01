#define _FILE_OFFSET_BITS 64

#include "operations.h"
#include "utils.h"
#include "vault.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <errno.h>
#include <limits.h>
#include <unistd.h>
#include <openssl/crypto.h>

static int handle_init(const char *path);
static int handle_mount(int argc, char *argv[]);

int main(int argc, char *argv[])
{
    if(argc<2){
        printf("invalid command");
        return 1;
    }
    if(strcmp(argv[1],"init")==0){
        if(argc!=3){
            printf("invalid command\n");
            printf("./vaultfs init *storage path*");
            return 1;
        }
       return handle_init(argv[2]);
    }
    else if(strcmp(argv[1],"mount")==0){
        if(argc<4){
            printf("invalid command\n");
            printf("./vaultfs mount *storage path* *mount path*");
            return 1;
        }
        return handle_mount(argc,argv);
    }
    else{
        printf("invalid command");
        return 1;    
    }
}

static int handle_init(const char *path){
    int result = 1;
    int data_created = 0;
    char password[256] = {0};
    char confirm_password[256] = {0};
    char data_path[PATH_MAX];
    char metadata_path[PATH_MAX];
    if(mkdir(path,0700)!=0){
        perror("Failed to create vault directory");
        return 1;
    }
    int n=snprintf(data_path,PATH_MAX,"%s/data",path);
    if(n<0 || n>=PATH_MAX){
        fprintf(stderr, "data path too long\n");
        goto cleanup;   
    }
    if(mkdir(data_path,0700)!=0){
         perror("failed to create data directory");
         goto cleanup;   
    }
    data_created=1;
    if(read_password("enter password",password,sizeof(password))!=0){
        goto cleanup;
    }
    if(read_password("confirm password",confirm_password,sizeof(confirm_password))!=0){
        goto cleanup;
    }
    if(strcmp(password,confirm_password)!=0){
        fprintf(stderr,"passwords dont match \n");
        goto cleanup;        
    }
    VaultMetadata metadata;
    if(vault_init(&metadata,password,strlen(password))!=0){
        goto cleanup;
    } 
    int p=snprintf(metadata_path,PATH_MAX,"%s/metadata.bin",path);
    if(p<0 || p>=PATH_MAX){
        fprintf(stderr, "Metadata path too long\n");
        goto cleanup;
    }
    if(vault_save_metadata(metadata_path,&metadata)!=0){
        goto cleanup;
    }
    result=0;
cleanup:
    OPENSSL_cleanse(password,sizeof(password));
    OPENSSL_cleanse(confirm_password,sizeof(confirm_password));
    if(result!=0){
        if(data_created && rmdir(data_path)!=0){
            perror("Failed to remove data directory");
        }

        if(rmdir(path)!=0){
            perror("Failed to remove vault directory");
        }
    }
    return result;
}

static int handle_mount(int argc, char *argv[]){
    VaultMetadata metadata = {0};
    VaultContext context = {0};

    char password[256] = {0};
    char metadata_path[PATH_MAX];
    char data_path[PATH_MAX];

    int result = 1;

    int n=snprintf(metadata_path,PATH_MAX,"%s/metadata.bin",argv[2]);
    if(n<0 || n>=PATH_MAX){
        fprintf(stderr, "metadata path too long\n");
        goto cleanup;   
    }

    int p=snprintf(data_path,PATH_MAX,"%s/data",argv[2]);
    if(p<0 || p>=PATH_MAX){
        fprintf(stderr, "data path too long\n");
        goto cleanup;   
    }

    if(vault_load_metadata(metadata_path,&metadata)!=0){
        fprintf(stderr, "Failed to load vault metadata\n");
        goto cleanup;
    }
    
    if(read_password("enter password:",password,sizeof(password))!=0){
        goto cleanup;
    }

    if(vault_unlock(&metadata,&context,password,strlen(password))!=0){
        fprintf(stderr, "Incorrect password or corrupted metadata\n");
        goto cleanup;
    }

    OPENSSL_cleanse(password,sizeof(password));
    if(realpath(data_path,context.storage_path)==NULL){
        perror("Failed to resolve data directory");
        goto cleanup;
    }

    /* Whole-file updates must run one request at a time. */
    int out = 1;
    argv[out++] = "-s";
    argv[out++] = argv[3];
    for(int i = 4; i < argc; ++i){
        if(strcmp(argv[i], "-s") != 0)
            argv[out++] = argv[i];
    }
    argv[out] = NULL;
    result = fuse_main(out, argv, &vault_operations, &context);
cleanup:
    OPENSSL_cleanse(password, sizeof(password));
    vault_lock(&context);
    return result;
}
