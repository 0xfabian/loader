#include <stdio.h>

#include "tiny_error.h"

void tiny_error_vset(struct tiny_error *error, const char *format, va_list args)
{
    if (error == NULL)
        return;

    (void)vsnprintf(error->message, sizeof(error->message), format, args);
}

void tiny_error_set(struct tiny_error *error, const char *format, ...)
{
    if (error == NULL)
        return;

    va_list args;

    va_start(args, format);

    tiny_error_vset(error, format, args);
    va_end(args);
}

const char *tiny_error_message(const struct tiny_error *error)
{
    return error != NULL && error->message[0] != '\0' ? error->message : "unspecified error";
}
