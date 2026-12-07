CC ?= cc

TARGET      := loader
SOURCE_DIR  := src
INCLUDE_DIR := include
BUILD_DIR   := build

DEBUG ?= 0
MODE  := $(BUILD_DIR)/.mode-$(DEBUG)

CFLAGS ?= -O3 -g -march=native -mtune=native
CFLAGS += -I$(INCLUDE_DIR) -D_FILE_OFFSET_BITS=64
CFLAGS += -std=c11 -Wall -Wextra -Wpedantic -Wformat=2 \
          -Wshadow -Wstrict-prototypes -pthread

ifeq ($(DEBUG),1)
CFLAGS := $(filter-out -O% -g%,$(CFLAGS)) -O0 -g3 -DLOG_VERBOSE
endif

LDLIBS += -ldl -pthread

EXPORTS := \
	log_write \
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

$(MODE):
	@mkdir -p $(@D)
	@rm -f $(BUILD_DIR)/.mode-*
	@touch $@

$(BUILD_DIR)/%.o: $(SOURCE_DIR)/%.c $(MODE) Makefile
	@mkdir -p $(@D)
	@printf "  CC       %s\n" "$<"
	@$(CC) $(CFLAGS) -MMD -MP -c $< -o $@

debug:
	@$(MAKE) --no-print-directory DEBUG=1 all

format:
	@set -e; for file in $(SOURCES) $(HEADERS); do \
		printf "  FORMAT   %s\n" "$$file"; \
		clang-format -i "$$file"; \
	done

format-check:
	@set -e; for file in $(SOURCES) $(HEADERS); do \
		printf "  CHECK    %s\n" "$$file"; \
		clang-format --dry-run --Werror "$$file"; \
	done

clean:
	@printf "  CLEAN    %s\n" "$(TARGET)"
	@rm -rf $(BUILD_DIR) $(TARGET)

-include $(DEPS)
