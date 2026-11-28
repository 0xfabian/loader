#define _POSIX_C_SOURCE 200809L

#include <sys/ioctl.h>
#include <string.h>
#include <unistd.h>

#include "terminal.h"

static bool color_override_set;
static bool color_override;

bool terminal_color_enabled(FILE *stream)
{
    if (color_override_set)
        return color_override;

    return stream != NULL && isatty(fileno(stream)) != 0;
}

void terminal_set_color(bool enabled)
{
    color_override = enabled;
    color_override_set = true;
}

size_t terminal_columns(FILE *stream)
{
    struct winsize window_size;

    if (stream != NULL && isatty(fileno(stream)) != 0 && ioctl(fileno(stream), TIOCGWINSZ, &window_size) == 0 && window_size.ws_col != 0)
        return window_size.ws_col;

    return 100;
}

const char *terminal_api_color(bool enabled)
{
    return enabled ? "\033[96m" : "";
}

const char *terminal_dll_color(bool enabled)
{
    return enabled ? "\033[94m" : "";
}

const char *terminal_color_reset(bool enabled)
{
    return enabled ? "\033[0m" : "";
}

const char *terminal_thread_id_color(bool enabled)
{
    return enabled ? "\033[32m" : "";
}

const char *terminal_address_color(bool enabled)
{
    return enabled ? "\033[33m" : "";
}

const char *terminal_parameter_color(bool enabled)
{
    return enabled ? "\033[35m" : "";
}

const char *terminal_label_color(bool enabled)
{
    return enabled ? "\033[1;31m" : "";
}

const char *terminal_fault_color(bool enabled)
{
    return enabled ? "\033[31m" : "";
}

const char *terminal_register_name_color(bool enabled)
{
    return enabled ? "\033[32m" : "";
}

const char *terminal_register_value_color(bool enabled)
{
    return enabled ? "\033[37m" : "";
}

const char *terminal_value_color(bool enabled)
{
    return enabled ? "\033[1;33m" : "";
}

const char *terminal_divider_color(bool enabled)
{
    return enabled ? "\033[90m" : "";
}

const char *terminal_status_color(bool enabled, const char *level)
{
    if (!enabled || level == NULL)
        return "";

    if (strcmp(level, "full") == 0)
        return "\033[32m";

    if (strcmp(level, "partial") == 0)
        return "\033[33m";

    if (strcmp(level, "stub") == 0)
        return "\033[36m";

    if (strcmp(level, "error stub") == 0)
        return "\033[31m";

    if (strcmp(level, "unimplemented") == 0)
        return "\033[2;37m";

    return "";
}

void terminal_print_api(FILE *stream, const char *api_name, bool color)
{
    fprintf(stream, "%s%s%s", terminal_api_color(color), api_name, terminal_color_reset(color));
}

void terminal_print_dll(FILE *stream, const char *dll_name, bool color)
{
    fprintf(stream, "%s%s%s", terminal_dll_color(color), dll_name, terminal_color_reset(color));
}

void terminal_print_import(FILE *stream, const char *api_name, const char *dll_name, bool color)
{
    terminal_print_api(stream, api_name, color);
    fputc('@', stream);
    terminal_print_dll(stream, dll_name, color);
}
