#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>

#include "log.h"
#include "terminal.h"

static const struct {
    const char *label;
    const char *color;
} log_levels[] = {
    [LOG_LEVEL_STOP]  = { "[STOP]", "\033[1;91m" },
    [LOG_LEVEL_ERROR] = { "[FAIL]", "\033[31m"   },
    [LOG_LEVEL_WARN]  = { "[WARN]", "\033[33m"   },
    [LOG_LEVEL_INFO]  = { "[INFO]", "\033[34m"   },
    [LOG_LEVEL_DEBUG] = { "[DBUG]", "\033[90m"   },
};

void log_write(enum log_level level, const char *module, const char *format, ...)
{
    int saved_errno = errno;
    char buffer[4096];
    FILE *stream = level == LOG_LEVEL_STOP ? stderr : stdout;

    if ((unsigned int)level >= sizeof(log_levels) / sizeof(log_levels[0]))
        return;

    bool use_color = terminal_color_enabled(stream);

    int prefix = snprintf(buffer, sizeof(buffer),
                          "%s%s%s ",
                          use_color ? log_levels[level].color : "",
                          log_levels[level].label,
                          use_color ? "\033[0m" : "");

    if (prefix < 0 || (size_t)prefix >= sizeof(buffer) - 1)
        goto out;

    if (module != NULL && *module != '\0') {
        int length = snprintf(buffer + prefix,
                              sizeof(buffer) - (size_t)prefix,
                              "%s: ", module);

        if (length < 0 ||
            (size_t)length >= sizeof(buffer) - (size_t)prefix - 1)
            goto out;

        prefix += length;
    }

    va_list args;
    va_start(args, format);

    int length = vsnprintf(buffer + prefix,
                           sizeof(buffer) - (size_t)prefix,
                           format, args);

    va_end(args);

    if (length < 0)
        goto out;

    size_t total = (size_t)prefix + (size_t)length;

    if (total >= sizeof(buffer))
        total = sizeof(buffer) - 1;

    buffer[total++] = '\n';

    size_t written = 0;

    while (written < total) {
        ssize_t result = write(fileno(stream), buffer + written, total - written);

        if (result < 0 && errno == EINTR)
            continue;

        if (result <= 0)
            break;

        written += (size_t)result;
    }

out:
    errno = saved_errno;
}
