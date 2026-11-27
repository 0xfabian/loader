CC ?= cc
CPPFLAGS += -Iinclude -D_FILE_OFFSET_BITS=64
CFLAGS ?= -O2 -g
CFLAGS += -std=c11 -Wall -Wextra -Wpedantic -Wformat=2 -Wshadow -Wstrict-prototypes
LDFLAGS ?=

TARGET := loader
SOURCES := src/main.c src/cli.c src/cli_options.c src/report.c src/image.c src/pe.c src/tiny_error.c src/misc.c src/log.c
BUILD_DIR := build
OBJECTS := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(SOURCES))
PROGRAM := $(TARGET)

.PHONY: all clean debug format format-check

all: $(PROGRAM)

$(PROGRAM): $(OBJECTS)
	$(CC) $(LDFLAGS) -o $@ $(OBJECTS)

$(BUILD_DIR)/%.o: src/%.c include/*.h include/internal/*.h
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

debug:
	$(MAKE) clean
	$(MAKE) CFLAGS='$(CFLAGS) -O0 -g3' all

format:
	clang-format -i include/*.h include/internal/*.h src/*.c

format-check:
	clang-format --dry-run --Werror include/*.h include/internal/*.h src/*.c

clean:
	rm -rf $(BUILD_DIR)
	rm -f $(PROGRAM)
