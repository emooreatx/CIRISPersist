// A deliberate mistake for the writer, by LD_PRELOAD: syncs that do nothing. NOSYNC=all: every one. NOSYNC=folders: those of
// a folder alone. NOSYNC=files: those of a file alone.
//
// And one that is no mistake. NOSYNC=twice: after each sync of a file another small file is changed and synced. That is a way round
// a fault of f2fs (README.md).
// NOSYNC=mark: after each sync of a file the time of its last change is set once more. That is what is tried for f2fs with
// fsync_mode=nobarrier. NOSYNC_LATE=<us>: each sync waits up to so long before it begins, so that others come in between.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int left_out(int fd) {
    const char *what = getenv("NOSYNC");
    struct stat s;
    if (!what) return 0;
    if (!strcmp(what, "all")) return 1;
    if (fstat(fd, &s)) return 0;
    return S_ISDIR(s.st_mode) ? !strcmp(what, "folders") : !strcmp(what, "files");
}

// For a file, other ways than an fsync. slow: 4 ms pass before it. datasync: an fdatasync in its place. round2: the bytes are written and
// waited for, then the file's time is set, and no fsync is made
static int other_way(int fd, int *done) {
    const char *what = getenv("NOSYNC");
    struct stat s;
    if (!what || fstat(fd, &s) || !S_ISREG(s.st_mode)) return 0;
    if (strstr(what, "slow")) usleep(4000);
    // cpinside: somebody else has f2fs write a checkpoint just now, after the store has set the file's time. Only a folder is synced, so no bytes of
    // the file are written by it
    if (strstr(what, "cpinside")) {
        static int folder = -1;
        char at[4096];
        const char *other = getenv("NOSYNC_OTHER");
        if (folder < 0 && other && strlen(other) < sizeof at) {
            strcpy(at, other);
            *strrchr(at, '/') = 0;
            folder = open(at, O_RDONLY | O_DIRECTORY);
        }
        int (*real)(int) = dlsym(RTLD_NEXT, "fsync");
        if (folder < 0 || real(folder)) { *done = -1; return 1; }
    }
    // remark: the fsync, and then the file's time is set once more
    if (strstr(what, "remark")) {
        int (*real)(int) = dlsym(RTLD_NEXT, "fsync");
        *done = real(fd);
        if (!*done) *done = futimens(fd, NULL);
        return 1;
    }
    if (strstr(what, "datasync")) {
        int (*data)(int) = dlsym(RTLD_NEXT, "fdatasync");
        *done = data(fd);
        // the file's time once more behind it, so that the folder's sync has something to write
        if (!*done && strstr(what, "again")) *done = futimens(fd, NULL);
        return 1;
    }
    if (strstr(what, "round2")) {
        *done = sync_file_range(fd, 0, 0, 7);
        if (!*done) *done = futimens(fd, NULL);
        return 1;
    }
    return 0;
}

static void late(void) {
    const char *most = getenv("NOSYNC_LATE");
    if (most && atoi(most) > 0) usleep(rand() % atoi(most));
}

static int mark(int fd) {
    const char *what = getenv("NOSYNC");
    struct stat s;
    if (!what || strcmp(what, "mark") || fstat(fd, &s) || S_ISDIR(s.st_mode)) return 0;
    return futimens(fd, NULL);
}

static int again(int fd, int (*real)(int)) {
    static int other = -1;
    static unsigned long n;
    const char *what = getenv("NOSYNC"), *at = getenv("NOSYNC_OTHER");
    struct stat s;
    if (!what || !at || strcmp(what, "twice") || fstat(fd, &s) || S_ISDIR(s.st_mode)) return 0;
    if (other < 0) other = open(at, O_RDWR | O_CREAT, 0600);
    n++;
    if (other < 0 || pwrite(other, &n, sizeof n, 0) != sizeof n) return -1;
    return real(other);
}

// NOSYNC=range: the bytes of a file are written and waited for, and its inode is not
static int range(int fd) {
    const char *what = getenv("NOSYNC");
    struct stat s;
    return what && !strcmp(what, "range") && !fstat(fd, &s) && !S_ISDIR(s.st_mode);
}

int fsync(int fd) {
    int (*real)(int) = dlsym(RTLD_NEXT, "fsync");
    if (range(fd)) return sync_file_range(fd, 0, 0, 7);
    if (left_out(fd)) return 0;
    late();
    int other;
    if (other_way(fd, &other)) return other;
    int done = real(fd);
    if (!done) done = mark(fd);
    return done ? done : again(fd, real);
}

int fdatasync(int fd) {
    int (*real)(int) = dlsym(RTLD_NEXT, "fdatasync");
    return left_out(fd) ? 0 : real(fd);
}
