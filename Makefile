CC ?= cc

TARGET      := loader
SOURCE_DIR  := src
INCLUDE_DIR := include
BUILD_DIR   := build

CFLAGS ?= -O3 -g -march=native -mtune=native
CFLAGS += -I$(INCLUDE_DIR) -D_FILE_OFFSET_BITS=64
CFLAGS += -std=c11 -Wall -Wextra -Wpedantic -Wformat=2 \
          -Wshadow -Wstrict-prototypes -pthread

LDLIBS += -ldl -pthread

EXPORTS := \
	log_err \
	log_warn \
	log_info \
	log_dbg \
	terminal_color_enabled \
	terminal_api_color \
	terminal_dll_color \
	terminal_color_reset \
	terminal_thread_id_color \
	terminal_address_color \
	terminal_parameter_color \
	host_guest_export \
	host_guest_rva \
	host_main_thread_invoke \
	host_main_thread_is_current \
	host_main_thread_register

LDFLAGS += $(foreach symbol,$(EXPORTS),-Wl,--export-dynamic-symbol=$(symbol))

SOURCES := $(sort $(shell find $(SOURCE_DIR) -type f -name '*.c'))
HEADERS := $(sort $(shell find $(SOURCE_DIR) $(INCLUDE_DIR) -type f -name '*.h'))
OBJECTS := $(patsubst $(SOURCE_DIR)/%.c,$(BUILD_DIR)/%.o,$(SOURCES))
DEPS    := $(OBJECTS:.o=.d)

.PHONY: all clean debug format format-check

all: $(TARGET)

$(TARGET): $(OBJECTS)
	@printf "  LD       %s\n" "$@"
	@$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)
	@printf "  SUCCESS  %s\n" "$@"

$(BUILD_DIR)/%.o: $(SOURCE_DIR)/%.c
	@mkdir -p $(@D)
	@printf "  CC       %s\n" "$<"
	@$(CC) $(CFLAGS) -MMD -MP -c $< -o $@

debug:
	@$(MAKE) --no-print-directory clean
	@$(MAKE) --no-print-directory CFLAGS="$(filter-out -O% -g%,$(CFLAGS)) -O0 -g3 -DLOGGING_ENABLED" all

format:
	@printf "  FORMAT   %s\n" "$(TARGET)"
	@clang-format -i $(SOURCES) $(HEADERS)

format-check:
	@printf "  CHECK    %s\n" "$(TARGET)"
	@clang-format --dry-run --Werror $(SOURCES) $(HEADERS)

clean:
	@printf "  CLEAN    %s\n" "$(TARGET)"
	@rm -rf $(BUILD_DIR) $(TARGET)

-include $(DEPS)
