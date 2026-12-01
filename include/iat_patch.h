#ifndef __LOADER_IAT_PATCH_H__
#define __LOADER_IAT_PATCH_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pe_abi.h"

#define IAT_PATCH_MODULE_ABI_VERSION 1u
#define IAT_PATCH_MODULE_SYMBOL "iat_patch_module_v1"
#define IAT_PATCH_MODULE_INIT_SYMBOL "iat_patch_module_init_v1"

/* Optional host-ABI entry point, called once per execution after mapping and
 * IAT installation, before guest TLS callbacks or the PE entry point.
 * Return 0 for success (or not applicable), nonzero for failure. */
typedef int (*iat_patch_module_init_fn)(void *image_base, size_t image_size);

#define IAT_PATCH_MODULE_INIT \
    __attribute__((visibility("default"))) int iat_patch_module_init_v1(void *image_base, size_t image_size)

/** Implementation completeness declared by one exported IAT replacement. */
enum iat_patch_level {
    IAT_PATCH_ERROR_STUB,
    IAT_PATCH_STUB,
    IAT_PATCH_PARTIAL,
    IAT_PATCH_FULL,
};

/*
 * The counted IAT trampoline tail-jumps to the API function using the
 * Microsoft ABI. Every patch function must use this convention and its real
 * Windows API signature; the generic pointer is only the metadata carrier
 * type.
 */
typedef void(PE_MS_ABI *iat_patch_target)(void);

/*
 * One callable API replacement in a module's NULL-terminated export table.
 * source_file is captured by IAT_PATCH_EXPORT for verbose coverage reports.
 */
struct iat_patch_export {
    const char *dll_name;
    const char *api_name; /* Ordinal imports use the normalized form "#42". */
    iat_patch_target target;
    enum iat_patch_level level;
    const char *source_file;
};

/*
 * The loader resolves this fixed descriptor symbol with dlsym() and walks the
 * export array until it reaches an entry whose dll_name is NULL.
 */
struct iat_patch_module {
    uint32_t abi_version;
    const struct iat_patch_export *exports;
};

/*
 * Use these initializers in a module's NULL-terminated export array. The
 * function expression must name a PE_MS_ABI function with the API's actual
 * signature. DLL matching is case-insensitive; API matching is case-sensitive.
 */
#define IAT_PATCH_EXPORT(dll, api, function, implementation_level) \
    {                                                              \
        .dll_name = (dll),                                         \
        .api_name = (api),                                         \
        .target = (iat_patch_target)(function),                    \
        .level = (implementation_level),                           \
        .source_file = __FILE__,                                   \
    }

#define IAT_PATCH_STRINGIFY_INNER(value) #value
#define IAT_PATCH_STRINGIFY(value) IAT_PATCH_STRINGIFY_INNER(value)

/* Pass import_ordinal as a decimal integer literal, e.g. 42 for API name #42. */
#define IAT_PATCH_EXPORT_ORDINAL(dll, import_ordinal, function, implementation_level) \
    {                                                                                 \
        .dll_name = (dll),                                                            \
        .api_name = "#" IAT_PATCH_STRINGIFY(import_ordinal),                          \
        .target = (iat_patch_target)(function),                                       \
        .level = (implementation_level),                                              \
        .source_file = __FILE__,                                                      \
    }

#define IAT_PATCH_EXPORT_END {0}

/* Each shared object defines exactly one discoverable module descriptor. */
#define IAT_PATCH_MODULE(export_table)                                                           \
    __attribute__((visibility("default"))) const struct iat_patch_module iat_patch_module_v1 = { \
        .abi_version = IAT_PATCH_MODULE_ABI_VERSION,                                             \
        .exports = (export_table),                                                               \
    }

#endif /* __LOADER_IAT_PATCH_H__ */
