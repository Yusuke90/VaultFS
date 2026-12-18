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

static int vault_fullpath(char *fullpath,const char *path){ //helper fn concatenates path and storage path
    int n = snprintf(fullpath,PATH_MAX,"%s%s",storage_path,path);

    if(n<0){
        return -EIO;
    }

    if(n >= PATH_MAX){
        return -ENAMETOOLONG;
    }
    return 0;
}

//one of the functions sent as a ptr to struct fuse ops gets attr of vault and the path needed
static int vault_getattr(const char *path,struct stat *stbuf,struct fuse_file_info *fi){
    (void) fi;
    char fullpath[PATH_MAX];
    int res=vault_fullpath(fullpath,path);
    if(res < 0){
        printf("path resolution(concatenation) in getattr failure");
        return res;
    }
    if(lstat(fullpath,stbuf)==-1){
        return -errno;
    }
    return 0;
}

static int vault_readdir(const char *path, void *buf, fuse_fill_dir_t filler, off_t offset, struct fuse_file_info *fi, enum fuse_readdir_flags flags){
    (void) fi;
    (void) offset;
    (void) flags;
    char fullpath[PATH_MAX];
    int res=vault_fullpath(fullpath,path);
    if(res < 0){
        printf("path resolution(concatenation) in readdir failure");
        return res;
    }
    
    DIR *dir =opendir(fullpath);
    if(dir==NULL){
        return -errno;
    }
    struct dirent *entry;
    while(1){/*readdir returns NULL for both EOF and error we use errno to distinguish*/
        errno=0;
        entry=readdir(dir);
        if(entry==NULL){
            res= -errno;
            break;
        }

        if(filler(buf,entry->d_name,NULL,0,0)!=0){
            break;
        }
    }

    if(closedir(dir)==-1 && res==0){ //res==0 so that we dont overwrite an earlier directory read
        res=-errno;
    }
    return res;
}

static struct fuse_operations vault_operations = {
    .getattr = vault_getattr,
    .readdir = vault_readdir,
};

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