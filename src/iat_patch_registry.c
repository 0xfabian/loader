#define _GNU_SOURCE

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <link.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>

#include "iat_patch_registry.h"
#include "terminal.h"
#include "log.h"

static const char *patch_level_name(enum iat_patch_level level)
{
    switch (level) {
    case IAT_PATCH_ERROR_STUB:
        return "error stub";
    case IAT_PATCH_STUB:
        return "stub";
    case IAT_PATCH_PARTIAL:
        return "partial";
    case IAT_PATCH_FULL:
        return "full";
    }
    return "invalid";
}

static bool patch_level_is_valid(enum iat_patch_level level)
{
    return level == IAT_PATCH_ERROR_STUB || level == IAT_PATCH_STUB || level == IAT_PATCH_PARTIAL || level == IAT_PATCH_FULL;
}

static bool module_path_is_shared_object(const char *name)
{
    size_t length = strlen(name);
    return length > 3 && strcmp(name + length - 3, ".so") == 0;
}

/* dlsym(handle, ...) can find a dependency's symbol. Only call symbols owned
 * by this particular module, avoiding duplicate callbacks or descriptors. */
static void *module_symbol(void *handle, const char *name)
{
    struct link_map *map = NULL;
    Dl_info info;
    (void)dlerror();
    void *symbol = dlsym(handle, name);

    if (dlerror() != NULL || symbol == NULL)
        return NULL;

    if (dlinfo(handle, RTLD_DI_LINKMAP, &map) != 0 || map == NULL || dladdr(symbol, &info) == 0 || (uintptr_t)info.dli_fbase != (uintptr_t)map->l_addr)
        return NULL;

    return symbol;
}

static int registry_keep_module(struct iat_patch_registry *registry, void *handle, struct tiny_err *err)
{
    if (registry->module_handle_count == SIZE_MAX / sizeof(*registry->module_handles)) {
        tiny_err_set(err, "patch module handle list is too large");
        return -1;
    }

    void **handles = realloc(registry->module_handles, (registry->module_handle_count + 1) * sizeof(*handles));

    if (handles == NULL) {
        tiny_err_set(err, "out of memory retaining patch module handle");
        return -1;
    }

    registry->module_handles = handles;
    registry->module_handles[registry->module_handle_count++] = handle;

    return 0;
}

static int registry_add_export(struct iat_patch_registry *registry,
                               const struct iat_patch_export *export,
                               struct tiny_err *err)
{
    const struct iat_patch_export *existing = iat_patch_registry_find_by_name(registry, export->dll_name, export->api_name);

    if (existing != NULL) {
        tiny_err_set(err, "duplicate patch export for %s@%s", export->api_name, export->dll_name);
        return -1;
    }

    if (registry->export_count == SIZE_MAX / sizeof(*registry->exports)) {
        tiny_err_set(err, "IAT patch export list is too large");
        return -1;
    }

    const struct iat_patch_export **items = realloc(registry->exports, (registry->export_count + 1) * sizeof(*items));

    if (items == NULL) {
        tiny_err_set(err, "out of memory growing IAT patch export list");
        return -1;
    }

    registry->exports = items;
    registry->exports[registry->export_count++] = export;

    return 0;
}

static int load_module(struct iat_patch_registry *registry, const char *path, struct tiny_err *err)
{
    void *handle = dlopen(path, RTLD_LAZY | RTLD_GLOBAL);
    bool retained = false;

    if (handle == NULL) {
        const char *message = dlerror();
        tiny_err_set(err, "cannot load patch module '%s': %s", path, message != NULL ? message : "unknown dynamic-loader error");
        return -1;
    }

    const struct iat_patch_module *module = module_symbol(handle, IAT_PATCH_MODULE_SYMBOL);

    if (module == NULL) {
        log_warn("ignoring shared object without %s: %s", IAT_PATCH_MODULE_SYMBOL, path);
        (void)dlclose(handle);
        return 0;
    }

    if (module->abi_version != IAT_PATCH_MODULE_ABI_VERSION || module->exports == NULL) {
        tiny_err_set(err, "patch module '%s' has an unsupported ABI or no export table", path);
        (void)dlclose(handle);
        return -1;
    }

    /* Even an empty export table can have a post-mapping initializer. */
    if (module_symbol(handle, IAT_PATCH_MODULE_INIT_SYMBOL) != NULL) {
        if (registry_keep_module(registry, handle, err) != 0)
            goto fail;

        retained = true;
        log_info("registered module initializer from %s", path);
    }

    for (size_t index = 0; index < 4096; ++index) {
        const struct iat_patch_export *export = &module->exports[index];

        if (export->dll_name == NULL) {
            if (!retained)
                (void)dlclose(handle);

            return 0;
        }

        if (export->dll_name[0] == '\0' || export->api_name == NULL || export->api_name[0] == '\0' || export->target == NULL || !patch_level_is_valid(export->level)) {
            tiny_err_set(err, "patch module '%s' has an invalid export at index %zu", path, index);
            goto fail;
        }

        if (!retained) {
            if (registry_keep_module(registry, handle, err) != 0)
                goto fail;

            retained = true;
        }

        if (registry_add_export(registry, export, err) != 0)
            goto fail;

        bool use_color = terminal_color_enabled(stderr);
        const char *level = patch_level_name(export->level);

        log_dbg("registered %s%s%s@%s%s%s as %s%s%s from %s", terminal_api_color(use_color), export->api_name, terminal_color_reset(use_color), terminal_dll_color(use_color), export->dll_name, terminal_color_reset(use_color), terminal_status_color(use_color, level), level, terminal_color_reset(use_color), export->source_file != NULL ? export->source_file : path);
    }

    tiny_err_set(err, "patch module '%s' has no NULL terminator within 4096 exports", path);

fail:
    if (!retained)
        (void)dlclose(handle);

    return -1;
}

static int scan_patch_directory(struct iat_patch_registry *registry, const char *directory, struct tiny_err *err)
{
    DIR *stream = opendir(directory);

    if (stream == NULL) {
        if (errno == ENOENT) {
            log_info("patch directory not found; imports will use unresolved-import sentinels: %s", directory);
            return 0;
        }

        tiny_err_set(err, "cannot open patch directory '%s': %s", directory, strerror(errno));
        return -1;
    }

    struct dirent *entry;

    while ((entry = readdir(stream)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
            continue;

        char path[PATH_MAX];
        int length = snprintf(path, sizeof(path), "%s/%s", directory, entry->d_name);

        if (length < 0 || (size_t)length >= sizeof(path)) {
            tiny_err_set(err, "patch module path is too long under '%s'", directory);
            (void)closedir(stream);
            return -1;
        }

        struct stat file_status;

        if (lstat(path, &file_status) != 0) {
            tiny_err_set(err, "cannot inspect patch path '%s': %s", path, strerror(errno));
            (void)closedir(stream);
            return -1;
        }

        if (S_ISDIR(file_status.st_mode)) {
            if (scan_patch_directory(registry, path, err) != 0) {
                (void)closedir(stream);
                return -1;
            }

            continue;
        }

        if (!S_ISREG(file_status.st_mode) || !module_path_is_shared_object(entry->d_name))
            continue;

        if (load_module(registry, path, err) != 0) {
            (void)closedir(stream);
            return -1;
        }
    }

    (void)closedir(stream);
    return 0;
}

void iat_patch_registry_init(struct iat_patch_registry *registry)
{
    if (registry != NULL)
        *registry = (struct iat_patch_registry){0};
}

int iat_patch_registry_load_from_directory(struct iat_patch_registry *registry, const char *directory, struct tiny_err *err)
{
    if (registry == NULL || directory == NULL || directory[0] == '\0') {
        tiny_err_set(err, "patch registry and nonempty module directory are required");
        return -1;
    }

    return scan_patch_directory(registry, directory, err);
}

int iat_patch_registry_initialize_modules(const struct iat_patch_registry *registry, void *image_base, size_t image_size, struct tiny_err *err)
{
    if (registry == NULL)
        return 0;

    if (image_base == NULL || image_size == 0) {
        tiny_err_set(err, "module initialization requires a mapped PE image");
        return -1;
    }

    for (size_t index = 0; index < registry->module_handle_count; ++index) {
        void *symbol = module_symbol(registry->module_handles[index], IAT_PATCH_MODULE_INIT_SYMBOL);

        if (symbol == NULL)
            continue;

        iat_patch_module_init_fn init = __extension__ (iat_patch_module_init_fn)symbol;
        Dl_info info;
        const char *name = dladdr(symbol, &info) != 0 && info.dli_fname != NULL ? info.dli_fname : "unknown module";
        int result = init(image_base, image_size);

        if (result != 0) {
            tiny_err_set(err, "patch module '%s' initialization failed (%d)", name, result);
            return -1;
        }

        log_info("initialized patch module %s", name);
    }

    return 0;
}

const struct iat_patch_export *iat_patch_registry_find_by_index(const struct iat_patch_registry *registry, size_t index)
{
    if (registry == NULL || index >= registry->export_count || registry->exports == NULL)
        return NULL;

    return registry->exports[index];
}

const struct iat_patch_export *iat_patch_registry_find_by_name(const struct iat_patch_registry *registry, const char *dll_name, const char *api_name)
{
    if (registry == NULL || dll_name == NULL || (registry->export_count != 0 && registry->exports == NULL))
        return NULL;

    for (size_t index = 0; index < registry->export_count; ++index) {
        const struct iat_patch_export *item = registry->exports[index];

        if (strcasecmp(item->dll_name, dll_name) != 0)
            continue;

        if (api_name != NULL && strcmp(item->api_name, api_name) == 0)
            return item;
    }

    return NULL;
}

void iat_patch_registry_destroy(struct iat_patch_registry *registry)
{
    if (registry == NULL)
        return;

    for (size_t index = 0; index < registry->module_handle_count; ++index)
        (void)dlclose(registry->module_handles[index]);

    free(registry->exports);
    free(registry->module_handles);

    *registry = (struct iat_patch_registry){0};
}
