#define _GNU_SOURCE

#include <asm/prctl.h>
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/ptrace.h>
#include <unistd.h>
#include <time.h>

#include "pe_abi.h"
#include "image.h"
#include "misc.h"
#include "iat.h"
#include "iat_patch_registry.h"
#include "log.h"
#include "pe.h"
#include "run.h"
#include "event.h"
#include "channel.h"
#include "disasm.h"
#include "host_internal.h"

enum {
    PE_TLS_DIRECTORY_SIZE = 40,
    PE_TLS_CALLBACK_PROCESS_ATTACH = 1,
    PE_TLS_MAX_INDEX = 65535,
    PE_TLS_MAX_CALLBACKS = 4096,
    PE_TLS_EXPANSION_SLOT_COUNT = 1024,
    GUEST_TEB_TLS_VECTOR_OFFSET = 0x58,
};

struct pe_tls_directory64 {
    uint64_t start_raw_data_va;
    uint64_t end_raw_data_va;
    uint64_t address_of_index_va;
    uint64_t address_of_callbacks_va;
    uint32_t size_of_zero_fill;
    uint32_t characteristics;
};

struct guest_nt_tib {
    void *exception_list;
    void *stack_base;
    void *stack_limit;
    void *subsystem_tib;
    void *fiber_data;
    void *arbitrary_user_pointer;
    struct guest_nt_tib *self;
};

struct guest_client_id {
    void *unique_process;
    void *unique_thread;
};

struct guest_peb {
    uint8_t reserved_00[0x10];
    void *image_base_address;
    uint8_t reserved_18[0x1000 - 0x18];
};

struct guest_teb {
    struct guest_nt_tib nt_tib;
    void *environment_pointer;
    struct guest_client_id client_id;
    void *active_rpc_handle;
    void **thread_local_storage_pointer;
    struct guest_peb *process_environment_block;
    uint32_t last_error_value;
    uint32_t count_of_owned_critical_sections;
    void *csr_client_thread;
    void *win32_thread_info;
    uint32_t user32_reserved[26];
    uint32_t user_reserved[5];
    void *wow32_reserved;
    uint32_t current_locale;
    uint32_t fp_software_status_register;
    uint8_t reserved_110[0x1480 - 0x110];
    void *tls_slots[64];
    uint8_t reserved_1680[8];
    void *reserved_1688[26];
    void *reserved_for_ole;
    void *reserved_1760[4];
    void **tls_expansion_slots;
};

struct guest_tls_state {
    void **vector;
    void *data;
    size_t data_size;
    uint32_t index;
    uint32_t callbacks_rva;
};

typedef void(PE_MS_ABI *guest_tls_callback_fn)(void *image_base, uint32_t reason, void *reserved);

_Static_assert(sizeof(struct guest_nt_tib) == 0x38, "x64 NT_TIB layout must match Windows GS offsets");
_Static_assert(offsetof(struct guest_teb, client_id) == 0x40, "x64 TEB client ID offset must match Windows");
_Static_assert(offsetof(struct guest_teb, thread_local_storage_pointer) == GUEST_TEB_TLS_VECTOR_OFFSET, "x64 TEB TLS vector offset must match GS:[0x58]");
_Static_assert(offsetof(struct guest_teb, process_environment_block) == 0x60, "x64 TEB PEB offset must match Windows");
_Static_assert(offsetof(struct guest_teb, tls_slots) == 0x1480, "x64 TEB TLS slots offset must match Windows");
_Static_assert(offsetof(struct guest_teb, tls_expansion_slots) == 0x1780, "x64 TEB TLS expansion offset must match Windows");
_Static_assert(offsetof(struct guest_peb, image_base_address) == 0x10, "x64 PEB image base offset must match Windows");

static bool image_va_to_rva(const struct pe_image_info *info, uint64_t va, size_t length, uint32_t *rva)
{
    if (info == NULL || rva == NULL || va < info->image_base)
        return false;

    uint64_t offset = va - info->image_base;

    if (offset > info->image_size || length > info->image_size - offset || offset > UINT32_MAX)
        return false;

    *rva = (uint32_t)offset;

    return true;
}

static void guest_tls_destroy(struct guest_tls_state *tls)
{
    if (tls == NULL)
        return;

    free(tls->vector);
    free(tls->data);
    *tls = (struct guest_tls_state){0};
}

static int guest_tls_initialize(const struct pe_file *pe, struct pe_mapped_image *image, struct guest_tls_state *tls, struct tiny_err *err)
{
    struct pe_directory tls_entry = pe_file_directory(pe, PE_DIRECTORY_TLS);

    if (tls_entry.rva == 0 && tls_entry.size == 0)
        return 0;

    if (tls_entry.rva == 0 || tls_entry.size < PE_TLS_DIRECTORY_SIZE) {
        tiny_err_set(err, "PE TLS directory is truncated or has no RVA");
        return -1;
    }

    struct pe_tls_directory64 *directory = pe_image_rva_ptr(image, tls_entry.rva, PE_TLS_DIRECTORY_SIZE);

    if (directory == NULL) {
        tiny_err_set(err, "PE TLS directory lies outside the mapped image");
        return -1;
    }

    const struct pe_image_info *info = pe_file_info(pe);
    uint32_t index_rva;

    if (directory->address_of_index_va == 0 || !image_va_to_rva(info, directory->address_of_index_va, sizeof(uint32_t), &index_rva)) {
        tiny_err_set(err, "PE TLS index location is outside the mapped image");
        return -1;
    }

    uint32_t tls_index;
    const void *index_source = pe_image_rva_ptr(image, index_rva, sizeof(tls_index));

    if (index_source == NULL) {
        tiny_err_set(err, "PE TLS index location cannot be read");
        return -1;
    }

    memcpy(&tls_index, index_source, sizeof(tls_index));

    if (tls_index > PE_TLS_MAX_INDEX) {
        tiny_err_set(err, "PE TLS index %u exceeds the loader's supported limit", tls_index);
        return -1;
    }

    size_t raw_data_size = 0;
    uint32_t raw_data_rva = 0;

    if (directory->start_raw_data_va != 0 || directory->end_raw_data_va != 0) {
        if (directory->start_raw_data_va == 0 || directory->end_raw_data_va < directory->start_raw_data_va) {
            tiny_err_set(err, "PE TLS template has an invalid start/end VA range");
            return -1;
        }

        uint64_t raw_data_size_64 = directory->end_raw_data_va - directory->start_raw_data_va;

        if (raw_data_size_64 > SIZE_MAX || !image_va_to_rva(info, directory->start_raw_data_va, (size_t)raw_data_size_64, &raw_data_rva)) {
            tiny_err_set(err, "PE TLS template range lies outside the mapped image");
            return -1;
        }

        raw_data_size = (size_t)raw_data_size_64;
    }

    if (raw_data_size > SIZE_MAX - directory->size_of_zero_fill) {
        tiny_err_set(err, "PE TLS template size overflows host size_t");
        return -1;
    }

    size_t data_size = raw_data_size + directory->size_of_zero_fill;
    uint32_t alignment_code = (directory->characteristics >> 20) & 0x0f;

    if (alignment_code > 14) {
        tiny_err_set(err, "PE TLS template alignment code %u is unsupported", alignment_code);
        return -1;
    }

    size_t alignment = alignment_code == 0 ? 16 : (size_t)1 << (alignment_code - 1);

    if (alignment < sizeof(void *))
        alignment = sizeof(void *);

    size_t allocation_size = data_size == 0 ? alignment : data_size;

    if (posix_memalign(&tls->data, alignment, allocation_size) != 0) {
        tls->data = NULL;
        tiny_err_set(err, "cannot allocate aligned PE TLS data block");
        return -1;
    }

    memset(tls->data, 0, allocation_size);

    if (raw_data_size != 0) {
        const void *raw_data = pe_image_rva_ptr(image, raw_data_rva, raw_data_size);

        if (raw_data == NULL) {
            tiny_err_set(err, "PE TLS template bytes lie outside the mapped image");
            goto fail;
        }

        memcpy(tls->data, raw_data, raw_data_size);
    }

    size_t tls_vector_count = (size_t)tls_index + 1;

    if (tls_vector_count > SIZE_MAX / sizeof(*tls->vector)) {
        tiny_err_set(err, "PE TLS vector allocation size overflows host size_t");
        goto fail;
    }

    tls->vector = calloc(tls_vector_count, sizeof(*tls->vector));

    if (tls->vector == NULL) {
        tiny_err_set(err, "cannot allocate PE TLS vector");
        goto fail;
    }

    tls->index = tls_index;
    tls->data_size = data_size;
    tls->vector[tls_index] = tls->data;

    if (pe_image_write(image, index_rva, &tls_index, sizeof(tls_index), err) != 0)
        goto fail;

    if (directory->address_of_callbacks_va != 0 && !image_va_to_rva(info, directory->address_of_callbacks_va, sizeof(uint64_t), &tls->callbacks_rva)) {
        tiny_err_set(err, "PE TLS callback array lies outside the mapped image");
        goto fail;
    }

    return 0;

fail:
    guest_tls_destroy(tls);

    return -1;
}

static int guest_tls_call_process_attach_callbacks(const struct pe_file *pe, struct pe_mapped_image *image, const struct guest_tls_state *tls, struct tiny_err *err)
{
    if (tls->callbacks_rva == 0)
        return 0;

    size_t image_size = pe_image_size(image);
    size_t callback_count_limit = (image_size - tls->callbacks_rva) / sizeof(uint64_t);

    if (callback_count_limit > PE_TLS_MAX_CALLBACKS)
        callback_count_limit = PE_TLS_MAX_CALLBACKS;

    const struct pe_image_info *info = pe_file_info(pe);

    for (size_t index = 0; index < callback_count_limit; ++index) {
        size_t callback_rva_offset = (size_t)tls->callbacks_rva + index * sizeof(uint64_t);
        const uint64_t *callback_value = pe_image_rva_ptr(image, (uint32_t)callback_rva_offset, sizeof(*callback_value));

        if (callback_value == NULL) {
            tiny_err_set(err, "PE TLS callback array is truncated");
            return -1;
        }

        uint64_t callback_va;
        memcpy(&callback_va, callback_value, sizeof(callback_va));

        if (callback_va == 0)
            return 0;

        uint32_t callback_rva;

        if (!image_va_to_rva(info, callback_va, 1, &callback_rva)) {
            tiny_err_set(err, "PE TLS callback VA 0x%" PRIx64 " lies outside the image", callback_va);
            return -1;
        }

        guest_tls_callback_fn callback = (guest_tls_callback_fn)(uintptr_t)(info->image_base + callback_rva);
        callback((void *)(uintptr_t)info->image_base, PE_TLS_CALLBACK_PROCESS_ATTACH, NULL);
    }

    tiny_err_set(err, "PE TLS callback array has no terminator within %u entries", PE_TLS_MAX_CALLBACKS);

    return -1;
}

static int guest_teb_initialize(struct guest_teb *teb, struct guest_peb *peb, void **tls_expansion_slots, const struct pe_image_info *info, const struct guest_tls_state *tls, struct tiny_err *err)
{
    pthread_attr_t attributes;
    int pthread_error = pthread_getattr_np(pthread_self(), &attributes);

    if (pthread_error != 0) {
        tiny_err_set(err, "cannot query child thread attributes: %s", strerror(pthread_error));
        return -1;
    }

    void *stack_address = NULL;
    size_t stack_size = 0;
    pthread_error = pthread_attr_getstack(&attributes, &stack_address, &stack_size);
    int destroy_error = pthread_attr_destroy(&attributes);

    if (pthread_error != 0) {
        tiny_err_set(err, "cannot query child stack range: %s", strerror(pthread_error));
        return -1;
    }

    if (destroy_error != 0) {
        tiny_err_set(err, "cannot release child thread attributes: %s", strerror(destroy_error));
        return -1;
    }

    if (stack_address == NULL || stack_size == 0 || (uintptr_t)stack_address > UINTPTR_MAX - stack_size) {
        tiny_err_set(err, "child thread stack range is invalid");
        return -1;
    }

    teb->nt_tib.stack_limit = stack_address;
    teb->nt_tib.stack_base = (void *)((uintptr_t)stack_address + stack_size);
    teb->nt_tib.self = &teb->nt_tib;
    teb->client_id.unique_process = (void *)(uintptr_t)getpid();
    teb->client_id.unique_thread = (void *)(uintptr_t)syscall(SYS_gettid);
    teb->thread_local_storage_pointer = tls->vector;
    teb->process_environment_block = peb;
    teb->last_error_value = 0;
    teb->current_locale = 0x0409;
    teb->tls_expansion_slots = tls_expansion_slots;
    peb->image_base_address = (void *)(uintptr_t)info->image_base;

    return 0;
}

static int enter_pe(const struct pe_file *pe,
                    struct pe_mapped_image *image,
                    const struct iat_patch_registry *patches,
                    size_t page_size,
                    int channel_fd,
                    int32_t *entry_status,
                    struct tiny_err *err)
{
    const struct pe_image_info *info = pe_file_info(pe);
    struct guest_tls_state tls = {0};
    void *guest_environment = MAP_FAILED;
    size_t guest_environment_size = 0;
    void **tls_expansion_slots = NULL;
    unsigned long previous_gs = 0;
    bool gs_changed = false;

    if (pe_image_enable_execution(image, err) != 0)
        return -1;

    if (iat_patch_registry_initialize_modules(patches,
                                              pe_image_rva_ptr(image, 0, 1), pe_image_size(image), err) != 0)
        goto fail;

    if (guest_tls_initialize(pe, image, &tls, err) != 0)
        goto fail;

    uint64_t teb_mapping_size = align_up_u64(sizeof(struct guest_teb), page_size);
    uint64_t peb_mapping_size = align_up_u64(sizeof(struct guest_peb), page_size);

    if (teb_mapping_size > SIZE_MAX - peb_mapping_size) {
        tiny_err_set(err, "guest TEB and PEB mapping size overflows host size_t");
        goto fail;
    }

    guest_environment_size = (size_t)(teb_mapping_size + peb_mapping_size);
    guest_environment = mmap(NULL, guest_environment_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (guest_environment == MAP_FAILED) {
        tiny_err_set(err, "cannot allocate guest TEB and PEB: %s", strerror(errno));
        goto fail;
    }

    struct guest_teb *teb = guest_environment;
    struct guest_peb *peb = (struct guest_peb *)((uint8_t *)guest_environment + teb_mapping_size);
    tls_expansion_slots = calloc(PE_TLS_EXPANSION_SLOT_COUNT, sizeof(*tls_expansion_slots));

    if (tls_expansion_slots == NULL) {
        tiny_err_set(err, "cannot allocate guest TLS expansion slots");
        goto fail;
    }

    if (guest_teb_initialize(teb, peb, tls_expansion_slots, info, &tls, err) != 0)
        goto fail;

    if (syscall(SYS_arch_prctl, ARCH_GET_GS, &previous_gs) != 0) {
        tiny_err_set(err, "cannot read current GS base: %s", strerror(errno));
        goto fail;
    }

    if (syscall(SYS_arch_prctl, ARCH_SET_GS, teb) != 0) {
        tiny_err_set(err, "cannot install guest TEB as GS base: %s", strerror(errno));
        goto fail;
    }

    gs_changed = true;

    if (guest_tls_call_process_attach_callbacks(pe, image, &tls, err) != 0)
        goto fail;

    /* TODO: Populate PEB loader lists and process parameters for APIs that read them. */
    struct timespec entry_time;

    if (clock_gettime(CLOCK_MONOTONIC, &entry_time) != 0) {
        tiny_err_set(err, "cannot read monotonic clock before PE entry: %s", strerror(errno));
        goto fail;
    }

    if (channel_fd >= 0 && channel_send_entry_started(channel_fd, &entry_time) != 0) {
        tiny_err_set(err, "cannot send PE-entry timestamp to parent: %s", strerror(errno));
        goto fail;
    }

    pe_entry_point_fn entry = (pe_entry_point_fn)(uintptr_t)(info->image_base + info->entry_rva);
    log_info("starting executable entry at 0x%016" PRIx64 " (RVA 0x%08" PRIx32 ")",
             info->image_base + info->entry_rva, info->entry_rva);
    *entry_status = entry();

    if (syscall(SYS_arch_prctl, ARCH_SET_GS, previous_gs) != 0) {
        tiny_err_set(err, "cannot restore original GS base: %s", strerror(errno));
        goto fail;
    }

    gs_changed = false;
    (void)munmap(guest_environment, guest_environment_size);
    free(tls_expansion_slots);
    guest_tls_destroy(&tls);

    return 0;

fail:
    if (gs_changed)
        (void)syscall(SYS_arch_prctl, ARCH_SET_GS, previous_gs);

    if (guest_environment != MAP_FAILED)
        (void)munmap(guest_environment, guest_environment_size);

    free(tls_expansion_slots);
    guest_tls_destroy(&tls);

    return -1;
}

struct guest_entry_context {
    const struct pe_file *pe;
    struct pe_mapped_image *image;
    const struct iat_patch_registry *patches;
    size_t page_size;
    int channel_fd;
    int32_t *entry_status;
    struct tiny_err *err;
    int result;
    bool completed;
};

static void guest_entry_start(void *userdata)
{
    struct guest_entry_context *context = userdata;

    context->result = enter_pe(
        context->pe,
        context->image,
        context->patches,
        context->page_size,
        context->channel_fd,
        context->entry_status,
        context->err
    );

    context->completed = true;
}

static pthread_mutex_t export_lock = PTHREAD_MUTEX_INITIALIZER;
static const struct pe_file *active_pe;
static struct pe_mapped_image *active_image;

void *host_guest_export(const char *name, size_t size)
{
    pthread_mutex_lock(&export_lock);
    uint32_t rva = pe_file_export_rva(active_pe, name, size);
    void *value = rva == 0 ? NULL : pe_image_rva_ptr(active_image, rva, size);

    pthread_mutex_unlock(&export_lock);
    return value;
}

void *host_guest_rva(uint32_t rva, size_t size)
{
    pthread_mutex_lock(&export_lock);
    void *value = active_image == NULL ? NULL : pe_image_rva_ptr(active_image, rva, size);
    pthread_mutex_unlock(&export_lock);
    return value;
}

static void set_export_image(const struct pe_file *pe, struct pe_mapped_image *image)
{
    pthread_mutex_lock(&export_lock);
    active_pe = pe;
    active_image = image;
    pthread_mutex_unlock(&export_lock);
}

static int enter_pe_hosted(const struct pe_file *pe,
                           struct pe_mapped_image *image,
                           const struct iat_patch_registry *patches,
                           size_t page_size,
                           int channel_fd,
                           int32_t *entry_status,
                           struct tiny_err *err)
{
    struct guest_entry_context context = {
        .pe = pe,
        .image = image,
        .patches = patches,
        .page_size = page_size,
        .channel_fd = channel_fd,
        .entry_status = entry_status,
        .err = err,
        .result = -1,
    };

    set_export_image(pe, image);

    int error = host_run(guest_entry_start, &context);

    set_export_image(NULL, NULL);

    if (error != 0) {
        tiny_err_set(err, "host_run: %s", strerror(error));
        return -1;
    }

    if (!context.completed) {
        tiny_err_set(err, "guest entry thread exited prematurely");
        return -1;
    }

    return context.result;
}

static _Noreturn void start_child(struct comm_channel *channel, const struct pe_file *pe, struct pe_mapped_image *image, size_t page_size, const struct pe_run_options *options)
{
    struct tiny_err err = {0};
    int32_t entry_status = 0;

    channel_child_setup(channel);

    if (setenv("PE_LOADER_ARGV0", options->argv0, 1) != 0)
        tiny_err_set(&err, "set PE argv[0]: %s", strerror(errno));
    else if (setenv("PE_LOADER_ARGS", options->arguments, 1) != 0)
        tiny_err_set(&err, "set PE command-line arguments: %s", strerror(errno));
    else if (sigprocmask(SIG_SETMASK, &channel->original_mask, NULL) != 0)
        tiny_err_set(&err, "restore child signal mask: %s", strerror(errno));
    else if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0)
        tiny_err_set(&err, "PTRACE_TRACEME: %s", strerror(errno));
    else if (raise(SIGSTOP) != 0)
        tiny_err_set(&err, "initial stop: %s", strerror(errno));
    else if (enter_pe_hosted(pe, image, options->patches, page_size, channel->pipe_write_fd, &entry_status, &err) == 0)
        _exit((unsigned char)entry_status);

    _exit(channel_send_error(channel->pipe_write_fd, tiny_err_get(&err)) == 0 ? EXIT_FAILURE : 125);
}

/*
 * The child has stopped when this runs. A missing IAT call faults on the
 * instruction fetch itself, with both RIP and si_addr at the slot sentinel.
 */
static void record_missing_call(struct iat *iat, struct event *event)
{
    if (event->kind != EVENT_RUNTIME_EXCEPTION)
        return;

    struct runtime_exception *exception = &event->data.exception;

    if (exception->signal_number != SIGSEGV || exception->signal_code != SEGV_ACCERR || !exception->has_registers || !exception->has_fault_address)
        return;

    if (exception->fault_address != exception->registers.rip)
        return;

    struct iat_slot *slot = iat_find_sentinel(iat, exception->fault_address);

    if (slot != NULL && slot->patch == NULL) {
        atomic_fetch_add_explicit(&slot->num_calls, 1, memory_order_relaxed);
        exception->missing_slot = slot;
    }
}

static void print_elapsed(const struct timespec *entry_time)
{
    struct timespec end_time;

    if (clock_gettime(CLOCK_MONOTONIC, &end_time) != 0)
        return;

    time_t elapsed_seconds = end_time.tv_sec - entry_time->tv_sec;
    long elapsed_nanoseconds = end_time.tv_nsec - entry_time->tv_nsec;

    if (elapsed_nanoseconds < 0) {
        --elapsed_seconds;
        elapsed_nanoseconds += 1000000000L;
    }

    double seconds = (double)elapsed_seconds + (double)elapsed_nanoseconds / 1000000000.0;

    if (elapsed_seconds == 0)
        log_info("program ran for %.3f ms", seconds * 1000.0);
    else if (elapsed_seconds < 60)
        log_info("program ran for %.3f s", seconds);
    else if (elapsed_seconds < 3600)
        log_info("program ran for %jd min %.1f s", (intmax_t)elapsed_seconds / 60, elapsed_seconds % 60 + (double)elapsed_nanoseconds / 1000000000.0);
    else
        log_info("program ran for %jd h %jd min", (intmax_t)elapsed_seconds / 3600, (intmax_t)elapsed_seconds / 60 % 60);
}

int run_pe(const struct pe_file *pe, struct iat *iat, const struct pe_run_options *options, struct tiny_err *err)
{
    struct pe_mapped_image *image = NULL;
    long host_page_size = sysconf(_SC_PAGESIZE);
    struct comm_channel channel;
    struct event event = {0};
    int result = -1;

    if (pe == NULL || iat == NULL || options == NULL || options->argv0 == NULL || options->arguments == NULL) {
        tiny_err_set(err, "parsed PE, IAT, and process arguments are required");
        return -1;
    }

    if (host_page_size <= 0) {
        tiny_err_set(err, "could not determine host page size");
        return -1;
    }

    size_t page_size = (size_t)host_page_size;

    if (pe_image_map_readonly(pe, &image, err) != 0)
        goto release_image;

    /* The parent installs all IAT mappings before the child inherits the image. */
    if (iat_install_run_targets(iat, image, err) != 0)
        goto release_image;

    if (getenv("LOADER_GDB") != NULL) {
        int32_t entry_status = 0;

        if (setenv("LOADER_ARGV0", options->argv0, 1) != 0 || setenv("LOADER_ARGS", options->arguments, 1) != 0) {
            tiny_err_set(err, "set guest environment: %s", strerror(errno));
            goto release_image;
        }

        result = enter_pe_hosted(
            pe,
            image,
            options->patches,
            page_size,
            -1,
            &entry_status,
            err);

        goto release_image;
    }

    if (channel_create(&channel, err) != 0)
        goto release_image;

    pid_t child_pid = fork();

    if (child_pid == 0)
        start_child(&channel, pe, image, page_size, options);

    if (child_pid < 0) {
        tiny_err_set(err, "fork: %s", strerror(errno));
        goto close_channel;
    }

    channel_parent_setup(&channel);
    bool has_entry_time = false;
    struct timespec entry_time = {0};

    for (;;) {
        result = channel_recv(&channel, child_pid, &event, err);

        if (result != 0)
            break;

        if (event.kind == EVENT_ENTRY_STARTED) {
            entry_time = event.data.entry_time;
            has_entry_time = true;
            continue;
        }

        if (has_entry_time)
            print_elapsed(&entry_time);

        record_missing_call(iat, &event);
        event_print(&event);

        if (event.kind == EVENT_RUNTIME_EXCEPTION) {
            disasm_print_exception_context(pe, &event.data.exception);

            if (event.data.exception.thread_isolated) {
                log_info("faulting thread %ld suspended; %zu non-faulted tracees remain",
                         (long)event.data.exception.tid,
                         event.data.exception.remaining_tracees);
                continue;
            }
        }

        break;
    }

close_channel:
    if (channel_destroy(&channel, result == 0 ? err : NULL) != 0)
        result = -1;

release_image:
    pe_image_unmap(image);

    return result;
}
