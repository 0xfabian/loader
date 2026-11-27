#include <stddef.h>

#include "misc.h"

int align_up_u64(uint64_t value, uint64_t alignment, uint64_t *result, struct tiny_error *error)
{
    if (result == NULL || alignment == 0) {
        tiny_error_set(error, "result and nonzero alignment are required");
        return -1;
    }

    uint64_t remainder = value % alignment;

    if (remainder == 0) {
        *result = value;
        return 0;
    }

    uint64_t increment = alignment - remainder;

    if (value > UINT64_MAX - increment) {
        tiny_error_set(error, "rounding 0x%llx up to alignment 0x%llx overflows", (unsigned long long)value, (unsigned long long)alignment);
        return -1;
    }

    *result = value + increment;

    return 0;
}
