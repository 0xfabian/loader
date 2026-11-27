#ifndef __LOADER_IAT_H__
#define __LOADER_IAT_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdatomic.h>
#include <stdint.h>

#include "iat_patch_registry.h"
#include "pe.h"
#include "tiny_err.h"

struct pe_mapped_image;

/* One metadata entry for an actual PE IAT cell. */
struct iat_slot {
    const char *dll_name;
    const char *api_name;  /* Ordinals normalize to a name such as "#42". */
    uint32_t rva;          /* RVA of this real IAT cell; slots need not be contiguous. */
    char ordinal_name[16]; /* Owns api_name when the import is ordinal. */
    bool delay_loaded;
    const struct iat_patch_export *patch;
    uint8_t *assembly_stub; /* Slot-specific code inside iat.stub_code. */
    _Atomic uint64_t num_calls;
};

/* Virtual IAT inventory plus the mapped table and run-only stub mapping. */
struct iat {
    uintptr_t address; /* Mapped address of the PE's IAT data-directory range. */
    uint32_t rva;      /* IAT data-directory RVA; individual slot RVAs remain authoritative. */
    size_t size;       /* IAT data-directory byte size, not a slot count. */
    struct iat_slot *slots;
    size_t slot_count;
    size_t slots_mapping_size;
    bool slots_shared;
    uint64_t image_base;
    uint8_t *stub_code;     /* RW-then-RX mmap backing assembly_stub pointers. */
    size_t stub_code_size;  /* Page-rounded mapping size, used by munmap. */
    void *sentinel_mapping; /* PROT_NONE addresses used by unpatched IAT slots. */
    size_t sentinel_mapping_size;
};

/**
 * @brief Build one virtual slot record for each normal and delay PE import.
 *
 * @param iat Receives owned slot records; must not be NULL.
 * @param pe Parsed PE whose import metadata defines the IAT entries.
 * @param err Optional diagnostic, populated on failure and untouched on
 *            success; NULL disables diagnostic text.
 *
 * @return Zero on success; nonzero on allocation or import enumeration failure.
 */
int iat_init_from_pe(struct iat *iat, const struct pe_file *pe, struct tiny_err *err);

/**
 * @brief Match loaded patch exports to IAT slots by DLL and API name.
 *
 * @param iat IAT inventory created by iat_init_from_pe.
 * @param registry Patch exports loaded from modules.
 * @param err Optional diagnostic, populated on failure and untouched on
 *            success; NULL disables diagnostic text.
 *
 * @return Zero on success; nonzero for invalid input.
 */
int iat_match_patches(struct iat *iat, const struct iat_patch_registry *registry, struct tiny_err *err);

/**
 * @brief Bind the virtual IAT description to its locations in a mapped image.
 *
 * The directory address and size describe the PE IAT directory when present;
 * each slot RVA is checked separately because entries need not be contiguous.
 *
 * @param iat IAT inventory.
 * @param image Mapped PE image.
 * @param err Optional diagnostic, populated on failure and untouched on
 *            success; NULL disables diagnostic text.
 *
 * @return Zero on success; nonzero if a directory or slot RVA is invalid.
 */
int iat_sync_from_image(struct iat *iat, struct pe_mapped_image *image, struct tiny_err *err);

/**
 * @brief Write each slot's generated stub or missing-import sentinel to image.
 *
 * @param iat Run-prepared IAT.
 * @param image Mapped PE image.
 * @param err Optional diagnostic, populated on failure and untouched on
 *            success; NULL disables diagnostic text.
 *
 * @return Zero on success; nonzero if any IAT cell cannot be written.
 */
int iat_sync_to_image(struct iat *iat, struct pe_mapped_image *image, struct tiny_err *err);

/**
 * @brief Bind slots to mapped PE cells and install run-time IAT targets.
 *
 * Creates shared slot storage and executable stubs only for installed patches.
 * Unmatched imports point directly to their per-slot inaccessible sentinels.
 *
 * @param iat Matched IAT inventory.
 * @param image Mapped PE image whose IAT cells will be updated.
 * @param err Optional diagnostic, populated on failure and untouched on
 *            success; NULL disables diagnostic text.
 *
 * @return Zero on success; nonzero if allocation, protection, or writes fail.
 */
int iat_install_run_targets(struct iat *iat, struct pe_mapped_image *image, struct tiny_err *err);

/**
 * @brief Find a slot from its derived missing-import sentinel address.
 *
 * The sentinel for slot i is derived from the IAT-owned mapping and its slot
 * index. It is not stored in every slot.
 *
 * @param iat Run-prepared IAT.
 * @param instruction_address Faulting instruction pointer.
 *
 * @return Borrowed slot for an exact sentinel address, otherwise NULL.
 */
struct iat_slot *iat_find_sentinel(struct iat *iat, uintptr_t instruction_address);

/**
 * @brief Release IAT slots and generated executable stubs.
 *
 * @param iat Initialized IAT; NULL is accepted.
 */
void iat_destroy(struct iat *iat);

/**
 * @brief Print patch coverage by DLL and optionally list each IAT slot.
 *
 * @param iat IAT with patch exports matched.
 * @param color Enable ANSI status colors when true.
 * @param verbose Include each API, patch source, and slot RVA/VA.
 * @param err Optional output diagnostic, populated on failure.
 *
 * @return Zero on success; nonzero if input is invalid or stdout fails.
 */
int iat_print_coverage(const struct iat *iat, bool color, bool verbose, struct tiny_err *err);

/**
 * @brief Print per-slot call counts recorded during the completed run.
 *
 * @param iat Initialized IAT after a run attempt. Slots start at zero even if setup fails.
 * @param color Enable ANSI status colors when true.
 * @param verbose Include slots with zero calls and patch provenance.
 * @param err Optional output diagnostic, populated on failure.
 *
 * @return Zero on success; nonzero if input is invalid or stdout fails.
 */
int iat_print_stats(const struct iat *iat, bool color, bool verbose, struct tiny_err *err);

#endif /* __LOADER_IAT_H__ */
