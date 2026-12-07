#ifdef LOGGING_ENABLED

#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>

#include "terminal.h"

static void log_vwrite(const char *label, const char *color,
                       const char *format, va_list args)
{
    int saved_errno = errno;
    char buffer[4096];
    bool use_color = terminal_color_enabled(stdout);

    int prefix = use_color
                     ? snprintf(buffer, sizeof(buffer), "%s[%s]\033[0m ", color, label)
                     : snprintf(buffer, sizeof(buffer), "[%s] ", label);

    if (prefix < 0 || (size_t)prefix >= sizeof(buffer) - 1)
        goto out;

    int length = vsnprintf(buffer + prefix,
                           sizeof(buffer) - prefix - 1,
                           format, args);

    if (length < 0)
        goto out;

    size_t total = (size_t)prefix + (size_t)length;

    if (total > sizeof(buffer) - 2)
        total = sizeof(buffer) - 2;

    buffer[total++] = '\n';

    ssize_t result;

    do {
        result = write(STDOUT_FILENO, buffer, total);
    } while (result < 0 && errno == EINTR);

out:
    errno = saved_errno;
}

void log_err(const char *format, ...)
{
    va_list args;

    va_start(args, format);
    log_vwrite("ERROR", "\033[1;31m", format, args);
    va_end(args);
}

void log_warn(const char *format, ...)
{
    va_list args;

    va_start(args, format);
    log_vwrite("WARN", "\033[1;33m", format, args);
    va_end(args);
}

void log_info(const char *format, ...)
{
    va_list args;

    va_start(args, format);
    log_vwrite("INFO", "\033[1;36m", format, args);
    va_end(args);
}

void log_dbg(const char *format, ...)
{
    va_list args;

    va_start(args, format);
    log_vwrite("DEBUG", "\033[1;33m", format, args);
    va_end(args);
}

#else

void log_err(const char *format, ...)
{
    (void)format;
}

void log_warn(const char *format, ...)
{
    (void)format;
}

void log_info(const char *format, ...)
{
    (void)format;
}

void log_dbg(const char *format, ...)
{
    (void)format;
}

#endif /* LOGGING_ENABLED */
