#ifndef __LOADER_IMAGE_H__
#define __LOADER_IMAGE_H__

#include <stddef.h>
#include <stdint.h>

#include "tiny_err.h"
#include "pe.h"

struct pe_mapped_image;

/**
 * @brief Reserve and populate an image with all headers and sections read-only.
 *
 * The mapping is suitable for a supervisor that forks a child to apply
 * process-local fixups and executable protections to its private COW copy.
 *
 * @param pe Parsed PE source; must remain alive while the image is mapped.
 * @param out Receives an owned mapping object on success; set to NULL on error.
 * @param err Optional diagnostic, populated on failure and untouched on
 *              success; NULL disables diagnostic text.
 *
 * @return 0 on success; nonzero when the image cannot be mapped read-only.
 */
int pe_image_map_readonly(const struct pe_file *pe, struct pe_mapped_image **out, struct tiny_err *err);

/**
 * @brief Apply PE section permissions to a read-only image mapping.
 *
 * Call in a forked child when the supervisor must retain a read-only baseline.
 *
 * @param image Image mapping created by pe_image_map_readonly.
 * @param err Optional diagnostic, populated on failure and untouched on
 *              success; NULL disables diagnostic text.
 *
 * @return 0 on success; nonzero if a section's host protections cannot be set.
 */
int pe_image_enable_execution(struct pe_mapped_image *image, struct tiny_err *err);

/**
 * @brief Release an image mapping created by pe_image_map_readonly.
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

/**
 * @brief Write a loader fixup to one page of a mapped image.
 *
 * The page's PE protection is restored before returning.
 *
 * @param image Valid mapped-image object.
 * @param rva Destination image-relative virtual address.
 * @param data Source bytes; must not be NULL when length is nonzero.
 * @param length Number of bytes to copy; must fit in one mapped host page.
 * @param err Optional diagnostic, populated on failure and untouched on
 *              success; NULL disables diagnostic text.
 *
 * @return 0 on success; nonzero if the range is invalid or page protection
 *         cannot be changed.
 */
int pe_image_write(struct pe_mapped_image *image, uint32_t rva, const void *data, size_t length, struct tiny_err *err);

#endif /* __LOADER_IMAGE_H__ */
