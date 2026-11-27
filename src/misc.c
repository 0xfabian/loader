#include <assert.h>
#include <stdint.h>

#include "misc.h"

uint64_t align_up_u64(uint64_t value, uint64_t alignment)
{
    assert(alignment != 0);

    uint64_t remainder = value % alignment;

    if (remainder == 0) {
        return value;
    }

    uint64_t increment = alignment - remainder;

    assert(value <= UINT64_MAX - increment);

    return value + increment;
}
