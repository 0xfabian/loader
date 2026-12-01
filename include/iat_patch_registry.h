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

/** Initialize an empty registry for dynamically loaded IAT patch modules. */
void iat_patch_registry_init(struct iat_patch_registry *registry);

/** Load modules recursively, retaining exporters and initialization-only modules. */
int iat_patch_registry_load_from_directory(struct iat_patch_registry *registry, const char *directory, struct tiny_err *err);

/**
 * Run optional host-ABI module initialization callbacks in the execution
 * process, after mapping, IAT installation and executable protections, but
 * before any guest code. NULL registry is accepted as an empty registry.
 * Return nonzero on the first callback failure; the guest must not start.
 */
int iat_patch_registry_initialize_modules(const struct iat_patch_registry *registry, void *image_base, size_t image_size, struct tiny_err *err);

/** Return a borrowed export by zero-based index, or NULL. */
const struct iat_patch_export *iat_patch_registry_find_by_index(const struct iat_patch_registry *registry, size_t index);

/** DLL matching is case-insensitive; API names are case-sensitive. */
const struct iat_patch_export *iat_patch_registry_find_by_name(const struct iat_patch_registry *registry, const char *dll_name, const char *api_name);

/** Release registry storage and unload retained modules. */
void iat_patch_registry_destroy(struct iat_patch_registry *registry);

#endif /* __LOADER_IAT_PATCH_REGISTRY_H__ */
