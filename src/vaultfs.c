#define _GNU_SOURCE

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
#include <fcntl.h> //file control commands
#include <limits.h>

static char storage_path[PATH_MAX];

static int vault_fullpath(char *fullpath,const char *path){ //helper fn concatenates path and storage path
    int n = snprintf(fullpath,PATH_MAX,"%s%s",storage_path,path); //returns number of bytes written

    if(n<0){
        return -EIO;
    }

    if(n >= PATH_MAX){
        return -ENAMETOOLONG;
    }
    return 0;
}

//functions sent as a ptr to struct fuse ops gets attr of vault and the path needed
static int vault_getattr(const char *path,struct stat *stbuf,struct fuse_file_info *fi){
    (void) fi;
    char fullpath[PATH_MAX];
    int res=vault_fullpath(fullpath,path);
    if(res < 0){
        printf("path resolution(concatenation) in getattr failure");
        return res;
    }
    if(lstat(fullpath,stbuf)==-1){ //lstat is used to get the stats of the file using fullpath and puts it in stbuf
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
        entry=readdir(dir); //readdir automatically advances the ptr
        if(entry==NULL){
            res= -errno;
            break;
        }

        if(filler(buf,entry->d_name,NULL,0,0)!=0){ //fills the entries from dir into the buf
            break;
        }
    }

    if(closedir(dir)==-1 && res==0){ //res==0 so that we dont overwrite an earlier directory read
        res=-errno;
    }
    return res;
}

static int vault_open(const char *path,struct fuse_file_info *fi){
    char fullpath[PATH_MAX];
    int res=vault_fullpath(fullpath,path);

    if(res<0){
        return res;
    }
    //finally fi is used and its used to store the flags associated to the path 
    int fd=open(fullpath,fi->flags);
    if(fd==-1){
        return -errno;
    }

    fi->fh=fd;
    return 0;
}

static int vault_read(const char *path, char *buf,size_t size, off_t offset, struct fuse_file_info *fi){
    (void) path;
    int fd=(int)fi->fh;
    ssize_t r=pread(fd,buf,size,offset); //returns the number of bytes read offset lets us read from anywhere in the file
    if(r==-1){
        return -errno;
    }
    return (int)r;
}

static int vault_release(const char *path,struct fuse_file_info *fi){
    (void)path;
    int fd=(int)fi->fh; 
    int r=close(fd); //not closing the fd can cause number of open files limit to exceed 
    if(r==-1){
        return -errno;
    }
    return 0;
}

static int vault_create(const char *path, mode_t mode, struct fuse_file_info *fi){
    char fullpath[PATH_MAX];
    int res=vault_fullpath(fullpath,path);

    if(res<0){
        return res;
    }

    int fd = open(fullpath,fi->flags | O_CREAT,mode);
    if(fd==-1){
        return -errno;
    }
    fi->fh=fd;
    return 0;
}

static int vault_write(const char *path,const char *buf,size_t size,off_t offset,struct fuse_file_info *fi){
    (void)path;
    int fd=(int)fi->fh;
    ssize_t r=pwrite(fd,buf,size,offset);
    if(r==-1){
        return -errno;
    }
    return (int)r;
}

static int vault_truncate(const char *path,off_t size,struct fuse_file_info *fi){
    int r;
    if(fi==NULL){
        char fullpath[PATH_MAX];
        int res=vault_fullpath(fullpath,path);
        if(res<0){
            return res;
        }
        r=truncate(fullpath,size);
        if(r==-1){
            return -errno;
        }
    }
    else{
        r=ftruncate((int)fi->fh,size);
        if(r==-1){
            return -errno;
        }
    }
    return 0;

}

static int vault_unlink(const char *path){
    char fullpath[PATH_MAX];
    int res=vault_fullpath(fullpath,path);
    if(res<0){
        return res;
    }
    int r=unlink(fullpath);
    if(r==-1){
        return -errno;
    }
    return 0;
}

static int vault_mkdir(const char *path,mode_t mode){
    char fullpath[PATH_MAX];
    int res=vault_fullpath(fullpath,path);
    if(res<0){
        return res;
    }
    int r=mkdir(fullpath,mode);
    if(r==-1){
        return -errno;
    }
    return 0;
}

static int vault_rmdir(const char *path){
    char fullpath[PATH_MAX];
    int res=vault_fullpath(fullpath,path);
    if(res<0){
        return res;
    }
    int r=rmdir(fullpath);
    if(r==-1){
        return -errno;
    }
    return 0;
}

static int vault_rename(const char *oldpath,const char *newpath,unsigned int flags){
    (void)flags;
    char fulloldpath[PATH_MAX];
    int res1=vault_fullpath(fulloldpath,oldpath);
    if(res1<0){
        return res1;
    }

    char fullnewpath[PATH_MAX];
    int res2=vault_fullpath(fullnewpath,newpath);
    if(res2<0){
        return res2;
    }

    int r = renameat2(AT_FDCWD, fulloldpath,AT_FDCWD, fullnewpath, flags);
    if(r==-1){
        return -errno;
    }

    return 0;
}

static struct fuse_operations vault_operations = {
    .getattr = vault_getattr,
    .readdir = vault_readdir,
    .open    = vault_open,
    .read    = vault_read,
    .release = vault_release,
    .create  = vault_create,
    .write   = vault_write,
    .truncate= vault_truncate,
    .unlink  = vault_unlink,
    .mkdir   = vault_mkdir,
    .rmdir   = vault_rmdir,
    .rename  = vault_rename,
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