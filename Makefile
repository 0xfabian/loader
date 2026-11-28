CC ?= cc
CPPFLAGS += -Iinclude -D_FILE_OFFSET_BITS=64
CFLAGS ?= -O2 -g
CFLAGS += -std=c11 -Wall -Wextra -Wpedantic -Wformat=2 -Wshadow -Wstrict-prototypes -pthread
LDFLAGS ?=

TARGET := loader
SOURCES := src/main.c src/cli_options.c src/run.c src/iat.c src/iat_patch_registry.c src/image.c src/pe.c src/tiny_err.c src/misc.c src/log.c src/terminal.c src/channel.c src/event.c src/disasm.c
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
