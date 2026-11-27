#ifndef __LOADER_IAT_PATCH_REGISTRY_H__
#define __LOADER_IAT_PATCH_REGISTRY_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "iat_patch.h"
#include "tiny_err.h"

struct iat_patch_registry {
    const struct iat_patch_export **exports;
    size_t export_count;
    void **module_handles;
    size_t module_handle_count;
};

/**
 * @brief Initialize an empty registry for dynamically loaded IAT patch modules.
 *
 * @param registry Receives an empty registry; NULL is ignored.
 */
void iat_patch_registry_init(struct iat_patch_registry *registry);

/**
 * @brief Load every patch export from shared objects under a directory.
 *
 * The registry keeps each exporting module loaded so its function pointers
 * remain valid. Matching exports to real IAT slots is the IAT's job. A missing
 * directory is treated as an empty patch directory.
 *
 * @param registry Initialized registry receiving matching exports and module
 *                  handles.
 * @param directory Directory recursively searched for `.so` modules.
 * @param err Optional diagnostic, populated on failure and untouched on
 *              success; NULL disables diagnostic text.
 *
 * @return 0 on success; nonzero for invalid modules, duplicate exports, or
 *         allocation and filesystem errors.
 */
int iat_patch_registry_load_from_directory(struct iat_patch_registry *registry, const char *directory, struct tiny_err *err);

/**
 * @brief Return one export in the registry by index.
 *
 * @param registry Initialized patch registry.
 * @param index Zero-based export index.
 *
 * @return Borrowed export or NULL when index is out of range.
 */
const struct iat_patch_export *iat_patch_registry_find_by_index(const struct iat_patch_registry *registry, size_t index);

/**
 * @brief Find a registered patch by normalized DLL and API names.
 *
 * DLL matching is case-insensitive; API matching is case-sensitive. Ordinal
 * APIs use the normalized form `#<decimal ordinal>`.
 *
 * @param registry Initialized registry.
 * @param dll_name DLL name.
 * @param api_name Symbol name or normalized ordinal such as `#42`.
 *
 * @return Borrowed export record or NULL when no patch is registered.
 */
const struct iat_patch_export *iat_patch_registry_find_by_name(const struct iat_patch_registry *registry, const char *dll_name, const char *api_name);

/**
 * @brief Release registry storage and unload retained patch modules.
 *
 * @param registry Registry initialized by iat_patch_registry_init; NULL is accepted.
 */
void iat_patch_registry_destroy(struct iat_patch_registry *registry);

#endif /* __LOADER_IAT_PATCH_REGISTRY_H__ */
