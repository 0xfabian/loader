#ifndef __LOADER_MISC_H__
#define __LOADER_MISC_H__

#include <stdint.h>

/**
 * @brief Round an unsigned value upward to a nonzero alignment boundary.
 *
 * This helper supports non-power-of-two alignments too, so callers can use it
 * for PE alignment values without assuming they are bit masks.
 *
 * @param value Value to round upward.
 * @param alignment Nonzero alignment interval; it need not be a power of two.
 *
 * @return The smallest aligned value greater than or equal to value.
 *
 * @pre alignment is nonzero and the rounded result fits in uint64_t. These
 *      are internal caller invariants and are asserted in debug builds.
 */
uint64_t align_up_u64(uint64_t value, uint64_t alignment);

#endif /* __LOADER_MISC_H__ */
