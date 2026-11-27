#define _POSIX_C_SOURCE 200809L
#include <stdbool.h>
#include <unistd.h>
#include <stdarg.h>
#include <stdio.h>

#include "log.h"

static void log_vwrite(const char *label, const char *color, const char *format, va_list args)
{
    bool use_color = isatty(STDERR_FILENO) != 0;

    if (use_color)
        fprintf(stderr, "%s[%s]\033[0m ", color, label);
    else
        fprintf(stderr, "[%s] ", label);

    vfprintf(stderr, format, args);
    fputc('\n', stderr);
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
    log_vwrite("DEBUG", "\033[1;30m", format, args);
    va_end(args);
}
