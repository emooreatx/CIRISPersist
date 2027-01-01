// A deliberate mistake for the writer, by LD_PRELOAD: syncs that do nothing. NOSYNC=all: every one. NOSYNC=folders: those of
// a folder alone. NOSYNC=files: those of a file alone.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static int left_out(int fd) {
    const char *what = getenv("NOSYNC");
    struct stat s;
    if (!what) return 0;
    if (!strcmp(what, "all")) return 1;
    if (fstat(fd, &s)) return 0;
    return S_ISDIR(s.st_mode) ? !strcmp(what, "folders") : !strcmp(what, "files");
}

int fsync(int fd) {
    int (*real)(int) = dlsym(RTLD_NEXT, "fsync");
    return left_out(fd) ? 0 : real(fd);
}

int fdatasync(int fd) {
    int (*real)(int) = dlsym(RTLD_NEXT, "fdatasync");
    return left_out(fd) ? 0 : real(fd);
}
