#ifndef __LOADER_IMAGE_H__
#define __LOADER_IMAGE_H__

#include <stddef.h>
#include <stdint.h>

#include "tiny_error.h"
#include "pe.h"

struct pe_mapped_image;

/**
 * @brief Reserve and populate a PE image at its preferred virtual base.
 *
 * This maps headers and sections but does not apply imports, TLS setup, or
 * execute any image instruction. The no-replace reservation makes a base
 * collision an explicit failure instead of clobbering host process mappings.
 *
 * @param pe Parsed PE source; must remain alive for this call.
 * @param out Receives an owned mapping object on success; set to NULL on error.
 * @param error Optional diagnostic, populated on failure and untouched on
 *              success; NULL disables diagnostic text.
 *
 * @return 0 on success; nonzero when the image is unsupported, the preferred
 *         range is occupied, or mapping/protection setup fails.
 *
 * @note Call this in the future tracee process, not the long-lived supervisor:
 *       the returned addresses describe only the calling process's mappings.
 */
int pe_image_map(const struct pe_file *pe, struct pe_mapped_image **out, struct tiny_error *error);

/**
 * @brief Release an image mapping created by pe_image_map.
 *
 * @param image Mapping to release; NULL is accepted.
 *
 * @note The mapping and object are invalid after this call.
 */
void pe_image_unmap(struct pe_mapped_image *image);

/**
 * @brief Get the preferred base VA used for this mapping.
 *
 * @param image Valid mapped-image object.
 *
 * @return Preferred 64-bit base VA; zero when image is NULL.
 */
uint64_t pe_image_base_va(const struct pe_mapped_image *image);

/**
 * @brief Get the reserved image size.
 *
 * @param image Valid mapped-image object.
 *
 * @return Number of bytes reserved; zero when image is NULL.
 */
size_t pe_image_size(const struct pe_mapped_image *image);

/**
 * @brief Convert an in-image RVA to a pointer in the current process.
 *
 * @param image Valid mapped-image object.
 * @param rva 32-bit image-relative virtual address.
 * @param length Number of bytes that must fit starting at rva.
 *
 * @return Pointer to the mapped bytes, or NULL when the range is invalid.
 *
 * @note The returned pointer does not change section protections. Callers that
 *       write loader fixups must use an API that performs and restores them.
 */
void *pe_image_rva_ptr(struct pe_mapped_image *image, uint32_t rva, size_t length);

#endif /* __LOADER_IMAGE_H__ */
