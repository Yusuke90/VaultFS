#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64

#include <stddef.h>
#include "operations.h"
#include "vault.h"
#include "file_crypto.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/openat2.h>
#include <openssl/crypto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Keep this in sync with file_crypto.c. Prefer moving its definition to
 * file_crypto.h once all callers share that header. */
#ifndef MAX_PLAINTEXT_SIZE
#define MAX_PLAINTEXT_SIZE (64ULL * 1024 * 1024)
#endif

/* One foreground mount per process. Run with -s (single request at a time).
 * The directory lock also excludes a second cooperating VaultFS mount. */
static int root_fd = -1;

static void *vault_start(struct fuse_conn_info *conn, struct fuse_config *cfg)
{
    (void)conn;
    struct fuse_context *fc = fuse_get_context();
    VaultContext *ctx = fc->private_data;
    cfg->attr_timeout = 0;
    cfg->entry_timeout = 0;
    cfg->negative_timeout = 0;
    cfg->direct_io = 1;
    cfg->nullpath_ok = 0;
    cfg->hard_remove = 0;

    if (ctx && ctx->unlocked) {
        root_fd = open(ctx->storage_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (root_fd >= 0 && flock(root_fd, LOCK_EX | LOCK_NB) == 0)
            return ctx;
        perror("Cannot lock vault data directory");
        if (root_fd >= 0)
            close(root_fd);
        root_fd = -1;
    }
    fuse_exit(fc->fuse);
    return NULL;
}

static void vault_stop(void *data)
{
    (void)data;
    if (root_fd >= 0)
        close(root_fd);
    root_fd = -1;
}

/* Pin the parent directory while the path-based crypto helpers run.
 * Require Linux openat2 and /proc. Never traverse backing symlinks. */
struct target {
    int parent;
    const char *name;
    VaultContext *ctx;
    char path[PATH_MAX];
};

static int resolve(const char *path, struct target *t)
{
    struct fuse_context *fc = fuse_get_context();
    t->ctx = fc ? fc->private_data : NULL;
    if (!t->ctx || !t->ctx->unlocked || root_fd < 0)
        return -EACCES;
    if (!path || path[0] != '/')
        return -EINVAL;

    const char *slash = strrchr(path, '/');
    t->name = slash + 1;
    if (!*t->name && slash == path)
        t->name = ".";
    else if (!*t->name || !strcmp(t->name, ".") || !strcmp(t->name, ".."))
        return -EINVAL;

    char dir[PATH_MAX] = ".";
    if (slash != path) {
        size_t n = (size_t)(slash - path - 1);
        if (!n || n >= sizeof(dir))
            return -ENAMETOOLONG;
        memcpy(dir, path + 1, n);
        dir[n] = 0;
    }
    struct open_how how = {
        .flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC,
        .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV
    };
    t->parent = syscall(SYS_openat2, root_fd, dir, &how, sizeof(how));
    if (t->parent < 0)
        return -errno;
    int n = snprintf(t->path, sizeof(t->path), "/proc/self/fd/%d/%s",
                     t->parent, t->name);
    if (n < 0 || (size_t)n >= sizeof(t->path)) {
        close(t->parent);
        return -ENAMETOOLONG;
    }
    return 0;
}

static int finish(struct target *t, int rc, int sync_dir)
{
    if (rc >= 0 && sync_dir && fsync(t->parent) < 0)
        rc = -errno;
    close(t->parent);
    return rc;
}

static int inspect(struct target *t, struct stat *st)
{
    if (fstatat(t->parent, t->name, st, AT_SYMLINK_NOFOLLOW) < 0)
        return -errno;
    if (S_ISDIR(st->st_mode))
        return 0;
    if (!S_ISREG(st->st_mode) || st->st_nlink != 1)
        return -EACCES;
    if (st->st_size < FILE_HEADER_SIZE)
        return -EIO;
    st->st_size -= FILE_HEADER_SIZE;
    if ((uint64_t)st->st_size > MAX_PLAINTEXT_SIZE)
        return -EFBIG;
    return 0;
}

static int vault_getattr(const char *path, struct stat *st, struct fuse_file_info *fi)
{
    (void)fi;
    struct target t;
    int rc = resolve(path, &t);
    if (rc < 0)
        return rc;
    return finish(&t, inspect(&t, st), 0);
}

static int vault_readdir(const char *path, void *buf, fuse_fill_dir_t fill,
                         off_t offset, struct fuse_file_info *fi,
                         enum fuse_readdir_flags flags)
{
    (void)offset;
    (void)fi;
    (void)flags;
    struct target t;
    int rc = resolve(path, &t);
    if (rc < 0)
        return rc;
    int fd = openat(t.parent, t.name, O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return finish(&t, -errno, 0);
    DIR *dir = fdopendir(fd);
    if (!dir) {
        rc = -errno;
        close(fd);
        return finish(&t, rc, 0);
    }
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) {
            rc = -errno;
            break;
        }
        if (fill(buf, entry->d_name, NULL, 0, 0))
            break;
    }
    if (closedir(dir) < 0 && !rc)
        rc = -errno;
    return finish(&t, rc, 0);
}

static void wipe(unsigned char *p, size_t n)
{
    if (p) {
        OPENSSL_cleanse(p, n);
        free(p);
    }
}

static int load(struct target *t, unsigned char **data, size_t *len)
{
    struct stat st;
    int rc = inspect(t, &st);
    if (rc < 0)
        return rc;
    if (S_ISDIR(st.st_mode))
        return -EISDIR;
    return read_encrypted_file(t->path, t->ctx->dek, data, len);
}

/* Use the current path on each request. Atomic replacements change the
 * backing inode. Keeping its fd in fi->fh would give stale reads. */
static int vault_read(const char *path, char *buf, size_t size, off_t offset,
                      struct fuse_file_info *fi)
{
    (void)fi;
    if (offset < 0)
        return -EINVAL;
    struct target t;
    int rc = resolve(path, &t);
    if (rc < 0)
        return rc;
    unsigned char *data = NULL;
    size_t len = 0;
    rc = load(&t, &data, &len);
    if (!rc && (uint64_t)offset < len && size) {
        size_t count = len - (size_t)offset;
        if (count > size)
            count = size;
        memcpy(buf, data + offset, count);
        rc = (int)count;
    }
    wipe(data, len);
    return finish(&t, rc, 0);
}

/* A resize uses offset as the desired length. Authenticate the previous
 * contents even for truncation to zero. New holes are zero-filled. */
static int change(const char *path, const char *buf, size_t count, off_t offset,
                  int resize, int append)
{
    if (offset < 0)
        return -EINVAL;
    if (count > MAX_PLAINTEXT_SIZE)
        return -EFBIG;
    struct target t;
    int rc = resolve(path, &t);
    if (rc < 0)
        return rc;
    unsigned char *old = NULL, *next = NULL;
    size_t len = 0, new_len = 0;
    rc = load(&t, &old, &len);
    if (rc)
        goto out;
    if (append)
        offset = (off_t)len;
    if ((uint64_t)offset > MAX_PLAINTEXT_SIZE - count) {
        rc = -EFBIG;
        goto out;
    }
    new_len = (size_t)offset + count;
    if (!resize && new_len < len)
        new_len = len;
    next = calloc(new_len ? new_len : 1, 1);
    if (!next) {
        rc = -ENOMEM;
        goto out;
    }
    if (new_len && len)
        memcpy(next, old, new_len < len ? new_len : len);
    if (count)
        memcpy(next + offset, buf, count);
    rc = write_encrypted_file(t.path, t.ctx->dek, next, new_len);
    if (!rc)
        rc = (int)count;
out:
    wipe(old, len);
    wipe(next, new_len);
    return finish(&t, rc, 1);
}

static int vault_write(const char *path, const char *buf, size_t size,
                       off_t offset, struct fuse_file_info *fi)
{
    if (!size)
        return 0;
    return change(path, buf, size, offset, 0, fi && (fi->flags & O_APPEND));
}

static int vault_truncate(const char *path, off_t size, struct fuse_file_info *fi)
{
    (void)fi;
    return change(path, NULL, 0, size, 1, 0);
}

static int vault_open(const char *path, struct fuse_file_info *fi)
{
    struct stat st;
    int rc = vault_getattr(path, &st, fi);
    if (rc)
        return rc;
    if (S_ISDIR(st.st_mode))
        return -EISDIR;
    fi->direct_io = 1;
    fi->fh = 0;
    if (fi->flags & O_TRUNC)
        return vault_truncate(path, 0, fi);
    return 0;
}

/* Publish an authenticated empty file with exclusive-create semantics. */
static int vault_create(const char *path, mode_t mode, struct fuse_file_info *fi)
{
    (void)mode;
    struct target t;
    int rc = resolve(path, &t);
    if (rc)
        return rc;
    unsigned char *raw = NULL;
    size_t len = 0;
    if (encrypt_file_contents(NULL, 0, t.ctx->dek, &raw, &len))
        return finish(&t, -EIO, 0);
    char tmp[PATH_MAX];
    int n = snprintf(tmp, sizeof(tmp), "/proc/self/fd/%d/.vfs-XXXXXX", t.parent);
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        free(raw);
        return finish(&t, -ENAMETOOLONG, 0);
    }
    int fd = mkostemp(tmp, O_CLOEXEC);
    if (fd < 0) {
        rc = -errno;
        free(raw);
        return finish(&t, rc, 0);
    }
    for (size_t done = 0; done < len;) {
        ssize_t r = write(fd, raw + done, len - done);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            rc = r < 0 ? -errno : -EIO;
            break;
        }
        done += (size_t)r;
    }
    free(raw);
    if (!rc && fsync(fd) < 0)
        rc = -errno;
    if (close(fd) < 0 && !rc)
        rc = -errno;
    if (!rc && renameat2(AT_FDCWD, tmp, t.parent, t.name, RENAME_NOREPLACE) < 0)
        rc = -errno;
    if (rc)
        unlink(tmp);
    fi->direct_io = 1;
    fi->fh = 0;
    return finish(&t, rc, 1);
}

static int vault_release(const char *path, struct fuse_file_info *fi)
{
    (void)path;
    (void)fi;
    return 0;
}

/* The write helper already syncs each replacement before publishing it. */
static int vault_fsync(const char *path, int datasync, struct fuse_file_info *fi)
{
    (void)datasync;
    (void)fi;
    struct target t;
    int rc = resolve(path, &t);
    return rc ? rc : finish(&t, 0, 1);
}

static int vault_mkdir(const char *path, mode_t mode)
{
    (void)mode;
    struct target t;
    int rc = resolve(path, &t);
    if (rc)
        return rc;
    if (mkdirat(t.parent, t.name, 0700) < 0)
        rc = -errno;
    return finish(&t, rc, 1);
}

static int remove_entry(const char *path, int flags)
{
    struct target t;
    int rc = resolve(path, &t);
    if (rc)
        return rc;
    if (unlinkat(t.parent, t.name, flags) < 0)
        rc = -errno;
    return finish(&t, rc, 1);
}

static int vault_unlink(const char *path) { return remove_entry(path, 0); }
static int vault_rmdir(const char *path) { return remove_entry(path, AT_REMOVEDIR); }

static int vault_rename(const char *from, const char *to, unsigned flags)
{
    if (flags & ~(RENAME_NOREPLACE | RENAME_EXCHANGE))
        return -EINVAL;
    struct target a, b;
    int rc = resolve(from, &a);
    if (rc)
        return rc;
    rc = resolve(to, &b);
    if (rc)
        return finish(&a, rc, 0);
    if (renameat2(a.parent, a.name, b.parent, b.name, flags) < 0)
        rc = -errno;
    int rc2 = finish(&b, rc, 1);
    rc = finish(&a, rc, 1);
    return rc ? rc : rc2;
}

const struct fuse_operations vault_operations = {
    .init = vault_start,
    .destroy = vault_stop,
    .getattr = vault_getattr,
    .readdir = vault_readdir,
    .open = vault_open,
    .read = vault_read,
    .write = vault_write,
    .create = vault_create,
    .release = vault_release,
    .truncate = vault_truncate,
    .fsync = vault_fsync,
    .unlink = vault_unlink,
    .mkdir = vault_mkdir,
    .rmdir = vault_rmdir,
    .rename = vault_rename
};

