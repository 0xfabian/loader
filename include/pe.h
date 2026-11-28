#ifndef __LOADER_PE_H__
#define __LOADER_PE_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "tiny_err.h"

#define PE_DIRECTORY_IAT 12u
#define PE_DIRECTORY_EXCEPTION 3u
#define PE_DIRECTORY_TLS 9u

struct pe_file;

/**
 * @brief Immutable values copied from the PE COFF and PE32+ optional headers.
 *
 * RVAs are image-relative 32-bit values; virtual addresses use the 64-bit
 * image_base. File offsets are reported separately by the mapping API.
 */
struct pe_image_info {
    uint16_t machine;
    uint16_t characteristics;
    uint16_t optional_magic;
    uint16_t subsystem;
    uint16_t dll_characteristics;
    uint32_t timestamp;
    uint32_t entry_rva;  /* 32-bit RVA; add image_base to obtain a VA. */
    uint64_t image_base; /* Preferred 64-bit virtual address. */
    uint32_t section_alignment;
    uint32_t file_alignment;
    uint32_t image_size;
    uint32_t headers_size;
    uint32_t checksum;
    uint32_t number_of_rva_and_sizes;
};

/**
 * @brief One section-table record, including both virtual and on-disk ranges.
 *
 * virtual_address is an RVA. raw_offset is a file offset. These address spaces
 * must not be compared directly or treated as interchangeable.
 */
struct pe_section {
    char name[9];
    uint32_t virtual_size;
    uint32_t virtual_address; /* Section start RVA, not a process VA. */
    uint32_t raw_size;
    uint32_t raw_offset; /* File offset of raw_size bytes. */
    uint32_t characteristics;
};

/**
 * @brief One standard PE data-directory entry.
 *
 * rva is normally an RVA, but the security/certificate directory uses a file
 * offset by PE specification.
 */
struct pe_directory {
    uint32_t rva; /* Directory RVA, except the security entry (file offset). */
    uint32_t size;
};

/**
 * @brief One import symbol recovered from a normal or delay-import table.
 *
 * String pointers are owned by the parsed pe_file and remain valid only until
 * pe_file_close. iat_rva identifies the slot the future binder will populate.
 */
struct pe_import {
    const char *dll_name;
    const char *symbol_name; /* NULL for an ordinal import. */
    uint16_t hint;
    uint16_t ordinal;
    uint32_t iat_rva; /* RVA of the slot to populate when binding imports. */
    bool by_ordinal;
    bool delay_loaded;
};

/**
 * @brief Read-only interpretation of a contiguous byte range at an RVA.
 *
 * A virtual zero-fill range has no file bytes: ptr is NULL and file_backed is
 * false. A file-backed ptr is borrowed from the read-only input mapping.
 */
struct pe_rva_view {
    /* NULL for virtual zero-fill; available is the contiguous mapped span. */
    const uint8_t *ptr;
    size_t available;
    bool file_backed;
    const char *section_name;
};

/**
 * @brief Parse a PE32+ file and retain its bytes in a read-only mapping.
 *
 * Parsing validates header/section ranges and extracts normal and delay import
 * metadata. The object owns the file mapping and all copied strings. It does not
 * load sections into a process image or execute code.
 *
 * @param out Receives the new object on success; set to NULL on failure. Must
 *            not be NULL.
 * @param path Input file path. It is opened read-only; the path is copied.
 * @param err Optional diagnostic, populated on failure and untouched on
 *              success; NULL disables diagnostic text.
 *
 * @return 0 on success; nonzero if the file cannot be opened, mapped, or parsed.
 *
 * @note This parser currently accepts PE32+ optional headers; PE32 input is
 *       rejected even though some metadata types use 32-bit fields.
 */
int pe_file_open(struct pe_file **out, const char *path, struct tiny_err *err);

/**
 * @brief Release parser state and its read-only input mapping.
 *
 * @param pe Object returned by pe_file_open; NULL is accepted.
 */
void pe_file_close(struct pe_file *pe);

/**
 * @brief Borrow the original path string.
 *
 * @param pe Parsed object; NULL is accepted.
 *
 * @return Path owned by pe, valid until pe_file_close, or NULL for NULL input.
 */
const char *pe_file_path(const struct pe_file *pe);

/**
 * @brief Borrow immutable PE header metadata.
 *
 * @param pe Parsed object; NULL is accepted.
 *
 * @return Metadata owned by pe, valid until pe_file_close, or NULL for NULL input.
 */
const struct pe_image_info *pe_file_info(const struct pe_file *pe);

/**
 * @brief Return the number of section headers parsed from the file.
 *
 * @param pe Parsed object; NULL is accepted.
 *
 * @return Section count, or zero for NULL input.
 */
size_t pe_file_section_count(const struct pe_file *pe);

/**
 * @brief Copy one section's metadata into caller-owned storage.
 *
 * @param pe Parsed object.
 * @param index Zero-based section-table index.
 * @param out Receives a value copy and must not be NULL. The copy remains
 *            valid after pe is closed.
 *
 * @return 0 on success; nonzero if pe/out is NULL or index is out of range.
 */
int pe_file_section(const struct pe_file *pe, size_t index, struct pe_section *out);

/**
 * @brief Read one of the 16 PE data-directory entries.
 *
 * @param pe Parsed object; NULL is accepted.
 * @param index Standard PE directory index (0 through 15).
 *
 * @return A value copy; { 0, 0 } if pe is NULL or the index is out of range.
 *
 * @note Directory index 4 is the certificate/security table and its first
 *       field is a file offset, despite the shared `rva` member name.
 */
struct pe_directory pe_file_directory(const struct pe_file *pe, size_t index);

/**
 * @brief Find a named export whose complete value lies within a mapped PE range.
 *
 * @param pe Parsed PE image.
 * @param name Case-sensitive, NUL-terminated export name.
 * @param size Required span in bytes.
 *
 * @return Direct export RVA, or zero for a missing, forwarded or invalid export.
 */
uint32_t pe_file_export_rva(const struct pe_file *pe, const char *name, size_t size);

/**
 * @brief Return the number of normal and delay-loaded import symbols.
 *
 * @param pe Parsed object; NULL is accepted.
 *
 * @return Import count, or zero for NULL input.
 */
size_t pe_file_import_count(const struct pe_file *pe);

/**
 * @brief Copy one import's metadata into caller-owned storage.
 *
 * @param pe Parsed object.
 * @param index Zero-based index in the combined import list.
 * @param out Receives metadata and must not be NULL. String fields are borrowed
 *            from pe and expire when pe_file_close is called.
 *
 * @return 0 on success; nonzero if pe/out is NULL or index is out of range.
 */
int pe_file_import(const struct pe_file *pe, size_t index, struct pe_import *out);

/**
 * @brief Resolve a contiguous span beginning at an image-relative address.
 *
 * The returned view never crosses a header/section boundary. Virtual zero-fill
 * is represented by ptr=NULL and file_backed=false instead of invented file
 * bytes; use the mapped-image API to read the actual zero-initialized memory.
 *
 * @param pe Parsed object.
 * @param rva 32-bit image-relative virtual address.
 * @param requested Minimum contiguous byte count required by the caller.
 * @param view Receives a borrowed view and must not be NULL. Any returned
 *             pointer expires when pe_file_close is called.
 * @param err Optional diagnostic, populated on failure and untouched on
 *              success; NULL disables diagnostic text.
 *
 * @return 0 on success; nonzero if the RVA is unmapped, truncated, or invalid.
 */
int pe_file_rva_view(const struct pe_file *pe,
                     uint32_t rva,
                     size_t requested,
                     struct pe_rva_view *view,
                     struct tiny_err *err);

/**
 * @brief Translate an RVA backed by an on-disk byte to a file offset.
 *
 * This uses section raw ranges rather than virtual addresses: zero-fill and
 * alignment padding do not have corresponding bytes in the input file.
 *
 * @param pe Parsed object.
 * @param rva 32-bit image-relative virtual address.
 * @param offset Receives the zero-based 64-bit file offset; must not be NULL.
 * @param err Optional diagnostic, populated on failure and untouched on
 *              success; NULL disables diagnostic text.
 *
 * @return 0 on success; nonzero if the RVA has no file-backed byte.
 */
int pe_file_rva_to_file_offset(const struct pe_file *pe, uint32_t rva, uint64_t *offset, struct tiny_err *err);

/**
 * @brief Copy the original header bytes for image mapping.
 *
 * The destination size is checked before any bytes are copied, so a failed
 * call leaves the destination unchanged.
 *
 * @param pe Parsed object.
 * @param dst Destination buffer; must not be NULL.
 * @param dst_size Destination capacity, at least SizeOfHeaders.
 * @param err Optional diagnostic, populated on failure and untouched on
 *              success; NULL disables diagnostic text.
 *
 * @return 0 on success; nonzero for invalid arguments or insufficient capacity.
 */
int pe_file_copy_headers(const struct pe_file *pe, void *dst, size_t dst_size, struct tiny_err *err);

/**
 * @brief Copy one section's raw file bytes to a caller-selected destination.
 *
 * This copies only SizeOfRawData bytes. It does not zero-fill or apply page
 * protections; the image mapper owns those decisions.
 *
 * @param pe Parsed object.
 * @param section_index Zero-based section-table index.
 * @param dst Destination buffer for RawSize bytes; must not be NULL.
 * @param dst_size Destination capacity, at least the section RawSize.
 * @param err Optional diagnostic, populated on failure and untouched on
 *              success; NULL disables diagnostic text.
 *
 * @return 0 on success; nonzero for invalid arguments or insufficient capacity.
 */
int pe_file_copy_section_raw(const struct pe_file *pe,
                             size_t section_index,
                             void *dst,
                             size_t dst_size,
                             struct tiny_err *err);

/**
 * @brief Look up a COFF machine identifier.
 *
 * @param machine IMAGE_FILE_MACHINE value.
 *
 * @return Static human-readable string; unknown values return "unknown".
 */
const char *pe_machine_name(uint16_t machine);

/**
 * @brief Look up a PE subsystem identifier.
 *
 * @param subsystem IMAGE_SUBSYSTEM value.
 *
 * @return Static human-readable string; unknown values return "unknown".
 */
const char *pe_subsystem_name(uint16_t subsystem);

/**
 * @brief Look up a standard data-directory index.
 *
 * @param index PE data-directory index, zero through fifteen.
 *
 * @return Static name, or "unknown" for an out-of-range index.
 */
const char *pe_directory_name(size_t index);

#endif /* __LOADER_PE_H__ */
