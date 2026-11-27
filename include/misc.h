#ifndef __LOADER_MISC_H__
#define __LOADER_MISC_H__

#include <stdint.h>

#include "tiny_error.h"

/**
 * @brief Round an unsigned value upward to a nonzero alignment boundary.
 *
 * This helper supports non-power-of-two alignments too, so callers can use it
 * for PE alignment values without assuming they are bit masks.
 *
 * @param value Value to round upward.
 * @param alignment Nonzero alignment interval; it need not be a power of two.
 * @param result Receives the rounded value. Must not be NULL.
 * @param error Optional diagnostic, populated on failure and untouched on
 *              success; NULL disables diagnostic text.
 *
 * @return 0 on success; nonzero for invalid arguments or uint64_t overflow.
 */
int align_up_u64(uint64_t value, uint64_t alignment, uint64_t *result, struct tiny_error *error);

#endif /* __LOADER_MISC_H__ */
