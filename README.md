# PE Loader

A native x86-64 PE executable loader for Linux with modular IAT patching,
import coverage analysis, call instrumentation, and runtime fault diagnostics.

## Build

To build the loader, run:

```bash
make -j
```

The resulting executable is placed in the project root.

Additional Makefile targets are available:

```bash
make debug        # Build with debugging information and logging enabled
make clean        # Remove all build artifacts
make format       # Format source and header files
make format-check # Check formatting without modifying files
```

## Usage

```bash
./loader <executable> [options]
```

| Option | Description |
|---|---|
| `--coverage` | Report import implementation coverage. |
| `--verbose` | Display individual imports in coverage reports. |
| `--stats` | Report execution time and IAT call counts. |
| `--args STRING` | Pass a Windows-style argument string. |
| `--patch-dir=DIR` | Specify the patch module directory. |
| `--color=MODE` | Set terminal colors: `auto`, `always`, or `never`. |
| `--help` | Display available options. |

The default patch directory is `../patches/`, relative to the current
working directory.

### Examples

```bash
./loader program.exe
./loader program.exe --coverage --verbose
./loader program.exe --stats
./loader program.exe --args "--example"
./loader program.exe --patch-dir=/path/to/modules
```

## Debugging

### GDB

Set `LOADER_GDB` to run the PE in GDB-compatible mode:

```bash
LOADER_GDB=1 gdb --args ./loader program.exe
```

This allows GDB to debug guest execution directly without interference
from the loader's normal process tracing mechanism.

### Thread fault isolation

By default, a fault in any guest thread terminates the entire guest process.

```bash
LOADER_ISOLATE_THREAD_FAULTS=1 ./loader program.exe
```

Enabling thread fault isolation allows individual guest threads to terminate
independently when they encounter a fault, without terminating the remaining
threads. This is useful for incremental patch development and debugging,
although continued execution may result in an inconsistent process state.

## Architecture

The loader maps a PE executable into memory, resolves its imports against
native shared-object modules, initializes the runtime environment, and
executes its entry point in a traced child process.

Features:

- PE image mapping and section permissions.
- Parsing of standard and delay-load PE import tables.
- Modular IAT patching.
- Microsoft x64 ABI interoperability.
- Static TLS initialization and TLS callbacks.
- GS-based TEB and minimal PEB initialization.
- Per-import call instrumentation.
- Unresolved import detection.
- Runtime fault and register reporting.

### IAT patching

Imports are matched against patch exports by DLL and API name.

Each resolved IAT entry points to a generated stub that atomically
increments its call counter before transferring control to the
implementation.

Unresolved entries point to inaccessible sentinel addresses, allowing
the loader to identify missing imports when they are called.

Coverage analysis operates independently of executable preparation
and runtime instrumentation.

### Runtime environment

Execution takes place in a child process. The parent monitors setup
errors, runtime faults, unresolved imports, and process termination.

The loader initializes the TEB, PEB, and static TLS required during
startup. Full Windows process initialization, dynamic TLS allocation,
and automatic dependency loading are not currently implemented.

## Patch modules

Patch modules are Linux shared objects (`.so`) loaded through `dlopen()`.

Each module exposes an array of `iat_patch_export` records describing
the imported DLL, API name, implementation function, and implementation
level.

Functions called directly by the PE must use `PE_MS_ABI` and match the
original API signature.

### Example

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

    uint64_t ticks = ((uint64_t)now.tv_sec + 11644473600ULL)
                   * 10000000ULL + (uint64_t)now.tv_nsec / 100;

    result->low = (uint32_t)ticks;
    result->high = (uint32_t)(ticks >> 32);
}

static const struct iat_patch_export exports[] = {
    IAT_PATCH_EXPORT("api-ms-win-core-sysinfo-l1-1-0.dll", "GetSystemTimeAsFileTime", GetSystemTimeAsFileTime, IAT_PATCH_FULL),
    IAT_PATCH_EXPORT_END,
};

IAT_PATCH_MODULE(exports);
```

`IAT_PATCH_MODULE` publishes the `iat_patch_module_v1` descriptor
discovered by the loader through `dlsym()`.
