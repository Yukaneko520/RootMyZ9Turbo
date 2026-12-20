/*
 * Shared helpers, logging and the completion protocol.
 *
 * Every log line carries a millisecond clock, matching wacom-native and
 * timer-native; the app strips it before tone matching.
 */
#include "histogram.h"

const char *g_completion_path;
int g_run_finished;
int g_verbose = 1;

static long long g_t0;

int now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int)(ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
}

void wlog(const char *fmt, ...)
{
    va_list ap;
    long long ms = now_ms() - g_t0;

    if (!g_verbose)
        return;
    printf("[%5lld.%03lld] ", ms / 1000, ms % 1000);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    fflush(stdout);
}

void finish_run(void)
{
    const unsigned char done = 1;
    int fd;

    if (g_run_finished)
        return;
    g_run_finished = 1;
    if (!g_completion_path)
        return;
    /* The app pre-creates this file and removes it on timeout.  Never create
     * it here, so a removed file cannot be resurrected. */
    fd = open(g_completion_path, O_WRONLY | O_TRUNC | O_CLOEXEC);
    if (fd < 0)
        return;
    (void)write(fd, &done, sizeof(done));
    close(fd);
}

int wr_file(const char *path, const char *data)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    size_t len = strlen(data);
    ssize_t n;

    if (fd < 0)
        return -1;
    n = write(fd, data, len);
    close(fd);
    return n == (ssize_t)len ? 0 : -1;
}

int wr_file_trunc(const char *path, const char *data)
{
    int fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);
    size_t len = strlen(data);
    ssize_t n;

    if (fd < 0)
        return -1;
    n = write(fd, data, len);
    close(fd);
    return n == (ssize_t)len ? 0 : -1;
}

int rd_file(const char *path, char *out, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t n;

    if (fd < 0)
        return -1;
    if (cap == 0) {
        close(fd);
        return -1;
    }
    n = read(fd, out, cap - 1);
    close(fd);
    if (n <= 0)
        return -1;
    out[n] = 0;
    return 0;
}

long rd_num(const char *path)
{
    char b[64];

    if (rd_file(path, b, sizeof(b)) != 0)
        return -1;
    return strtol(b, NULL, 0);
}

unsigned u32le(const unsigned char *b, size_t o)
{
    unsigned v;

    memcpy(&v, b + o, 4);
    return v;
}

unsigned long long u64le(const unsigned char *b, size_t o)
{
    unsigned long long v;

    memcpy(&v, b + o, 8);
    return v;
}
