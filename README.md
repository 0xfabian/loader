# PE Loader

`loader` parses the PE's normal and delay imports into an IAT inventory, loads
patch exports from shared-object modules, and matches exports to imports by DLL
and API name. `--coverage` reports the matched inventory without preparing
run-time counters or generated code. Normal execution installs run-time IAT
targets and starts the PE entry point in a traced child process.

## Build and run

From the workspace root:

```bash
cd loader && make
cd ../patches && make
cd ../loader
./loader ../game_scarlett_master.exe
```

The default patch search path is `../patches/`, relative to the loader's
current working directory. Use `--patch-dir=DIR` to select another directory.

```bash
./loader ../game_scarlett_master.exe --coverage
./loader ../game_scarlett_master.exe --coverage --verbose
./loader ../game_scarlett_master.exe --stats
./loader ../game_scarlett_master.exe --args "skipIIS -windowed"
./loader ../game_scarlett_master.exe --patch-dir=/path/to/modules
./loader --help
```

- Default mode runs the PE entry point in a child and reports its first setup
  error, unresolved IAT call, or other captured fault.
- `--coverage` shows patched/total API counts per DLL and overall. It exits
  before allocating shared run counters or executable stubs.
- `--coverage --verbose` lists each import and its implementation level. Long
  API names are shortened to fit the terminal width.
- `--stats` reports elapsed time and only per-slot calls observed before
  execution stopped.
- `--args STRING` passes a raw Windows-style argument string to the PE CRT;
  the input path becomes `argv[0]`.
- `--verbose` applies only to coverage reports.
- `--color=auto|always|never` controls terminal colors; `auto` is the default.

## IAT and patch model

The PE import table supplies an inventory of `iat_slot` records owned by
`struct iat`. Each slot records its DLL, API, and its own IAT-cell RVA; the RVA
is authoritative because entries need not be one contiguous array. Ordinal
imports are normalized to API names such as `#42` for matching and reporting.

Patch modules publish `iat_patch_export` records. The independent
`iat_patch_registry` loads these records from shared objects and retains the
module handles. Each export contains the DLL/API key, Microsoft-ABI target
function, and implementation level (`full`, `partial`, `stub`, or `error stub`).
The IAT matches these exports by DLL and API name. An import with no matching
export is `unimplemented`; there is no export record for a missing
implementation.

Coverage uses the parsed slots and matched exports only. During a run, the IAT
moves its slot records into shared memory and initializes each slot's
`num_calls`. The IAT owns a page-rounded mmap for generated code, with one small
stub for every patched IAT slot. A stub atomically increments that slot's
`num_calls` and tail-jumps to its patch function. The parent maps a separate
`PROT_NONE` sentinel range and unmatched IAT cells point to their per-slot
sentinel address. If execution faults there, the fault address identifies the
unresolved slot. The run records one attempted call, and the event printer
shows the DLL/API and slot RVA.

The parent `main` coordinates PE parsing, IAT inventory, patch loading and
matching, then either prints coverage or calls `run_pe`. This function prepares
the PE mappings and IAT targets, creates the communication channel, and forks
the child. Before the entry point, the child applies PE section permissions,
copies the PE's static TLS template into a zero-filled, correctly aligned block,
sets the TLS index and vector, and invokes any PE TLS callbacks with
`DLL_PROCESS_ATTACH`. It also installs a GS-based TEB with the self pointer,
stack bounds, process/thread IDs, TLS vector, and a minimal PEB containing the
image base. The parent waits on the channel for a setup error, runtime exception,
or process exit. The channel combines the child's diagnostic pipe with SIGCHLD
notifications and captures registers at a fault. `run_pe` records any missing
IAT call before cleanup. The CLI prints the event and, with `--stats`, prints
the collected counts. The TEB and PEB currently provide the startup fields
observed so far; loader lists, process parameters, and dynamic TLS allocation
are not implemented yet.

The loader currently maps only the selected PE and explicit patch modules. It
does not automatically load neighboring DLLs from the game directory; those
would add their own import and initialization requirements and can be handled
as a separate compatibility layer later.

## Writing an IAT patch module

Patch source lives outside this project in `../patches/`. Its Makefile builds
one shared object in `../patches/` for each source in `../patches/src/`.
Include the public API as a system header. Every function called from the PE
must use `PE_MS_ABI` and the real Windows API signature; ordinary Linux helper
functions can use the host ABI.

For example, `../patches/src/sysinfo.c` implements and exports
`GetSystemTimeAsFileTime`:

```c
#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <time.h>

#include <iat_patch.h>

struct win_filetime {
    uint32_t low;
    uint32_t high;
};

static void PE_MS_ABI GetSystemTimeAsFileTime(struct win_filetime *result)
{
    struct timespec now;

    if (clock_gettime(CLOCK_REALTIME, &now) != 0) {
        result->low = 0;
        result->high = 0;
        return;
    }

    uint64_t ticks = ((uint64_t)now.tv_sec + 11644473600ULL) * 10000000ULL + (uint64_t)now.tv_nsec / 100;

    result->low = (uint32_t)ticks;
    result->high = (uint32_t)(ticks >> 32);
}

static const struct iat_patch_export exports[] = {
    IAT_PATCH_EXPORT("api-ms-win-core-sysinfo-l1-1-0.dll", "GetSystemTimeAsFileTime", GetSystemTimeAsFileTime, IAT_PATCH_FULL),
    IAT_PATCH_EXPORT_END,
};

IAT_PATCH_MODULE(exports);
```

One array can contain multiple `IAT_PATCH_EXPORT` entries. The final
`IAT_PATCH_EXPORT_END` terminates the table. `IAT_PATCH_MODULE(exports)`
publishes the fixed `iat_patch_module_v1` descriptor that the loader discovers
with `dlopen()` and `dlsym()`.

The implementation level describes the behavior of an existing callable
patch. If the DLL/API pair is absent from the PE, the loader warns that the
patch export is unused. If the PE imports an API and no patch exports it,
coverage reports `UNIMPLEMENTED` and execution directs that IAT cell to its
inaccessible sentinel.
