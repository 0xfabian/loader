#include <stdio.h>

#include "tiny_err.h"

void tiny_err_vset(struct tiny_err *err, const char *format, va_list args)
{
    if (err == NULL)
        return;

    (void)vsnprintf(err->message, sizeof(err->message), format, args);
}

void tiny_err_set(struct tiny_err *err, const char *format, ...)
{
    if (err == NULL)
        return;

    va_list args;

    va_start(args, format);

    tiny_err_vset(err, format, args);
    va_end(args);
}

const char *tiny_err_get(const struct tiny_err *err)
{
    return err != NULL && err->message[0] != '\0' ? err->message : "unspecified error";
}
