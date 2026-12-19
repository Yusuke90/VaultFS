#include "utils.h"
#include <stdio.h>
#include <errno.h>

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
