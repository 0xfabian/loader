CC ?= cc
CPPFLAGS += -Iinclude -D_FILE_OFFSET_BITS=64
CFLAGS ?= -O3 -g -march=native -mtune=native
CFLAGS += -std=c11 -Wall -Wextra -Wpedantic -Wformat=2 -Wshadow -Wstrict-prototypes -pthread
LDFLAGS ?=
LDFLAGS += -Wl,--export-dynamic-symbol=log_err -Wl,--export-dynamic-symbol=log_warn -Wl,--export-dynamic-symbol=log_info -Wl,--export-dynamic-symbol=log_dbg -Wl,--export-dynamic-symbol=terminal_color_enabled -Wl,--export-dynamic-symbol=terminal_api_color -Wl,--export-dynamic-symbol=terminal_dll_color -Wl,--export-dynamic-symbol=terminal_color_reset -Wl,--export-dynamic-symbol=terminal_thread_id_color -Wl,--export-dynamic-symbol=terminal_address_color -Wl,--export-dynamic-symbol=terminal_parameter_color
LDFLAGS += -Wl,--export-dynamic-symbol=host_guest_export -Wl,--export-dynamic-symbol=host_guest_rva
LDFLAGS += -Wl,--export-dynamic-symbol=host_main_thread_invoke
LDFLAGS += -Wl,--export-dynamic-symbol=host_main_thread_is_current
LDFLAGS += -Wl,--export-dynamic-symbol=host_main_thread_register

TARGET := loader
SOURCES := src/main.c src/cli_options.c src/run.c src/iat.c src/iat_patch_registry.c src/image.c src/pe.c src/tiny_err.c src/misc.c src/log.c src/terminal.c src/channel.c src/event.c src/disasm.c src/host.c
BUILD_DIR := build
OBJECTS := $(patsubst %.c,$(BUILD_DIR)/%.o,$(SOURCES))
PROGRAM := $(TARGET)

.PHONY: all clean debug format format-check

all: $(PROGRAM)

$(PROGRAM): $(OBJECTS)
	$(CC) $(LDFLAGS) -o $@ $(OBJECTS) -ldl -pthread

$(BUILD_DIR)/%.o: %.c include/*.h
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

debug:
	$(MAKE) clean
	$(MAKE) CFLAGS='$(CFLAGS) -O0 -g3' all

format:
	clang-format -i include/*.h src/*.c

format-check:
	clang-format --dry-run --Werror include/*.h src/*.c

clean:
	rm -rf $(BUILD_DIR)
	rm -f $(PROGRAM)
