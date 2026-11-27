#ifndef __LOADER_PE_INTERNAL_H__
#define __LOADER_PE_INTERNAL_H__

#include "pe.h"

struct pe_import_owned {
    char *dll_name;
    char *symbol_name;
    uint16_t hint;
    uint16_t ordinal;
    uint32_t iat_rva;
    bool by_ordinal;
    bool delay_loaded;
};

/*
 * Keep parser storage private. Consumers receive immutable metadata through
 * pe.h so they cannot accidentally mutate the backing file representation.
 */
struct pe_file {
    int fd;
    const uint8_t *bytes;
    size_t file_size;
    char *path;

    struct pe_image_info info;
    struct pe_section *sections;
    size_t section_count;
    struct pe_directory directories[16];
    struct pe_import_owned *imports;
    size_t import_count;
    size_t import_capacity;
};

#endif /* __LOADER_PE_INTERNAL_H__ */
