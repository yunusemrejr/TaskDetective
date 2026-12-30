CC      := gcc
GTK_CFLAGS := $(shell pkg-config --cflags gtk+-3.0)
GTK_LIBS   := $(shell pkg-config --libs gtk+-3.0)

WARN_FLAGS := -Wall -Wextra -Wpedantic -Wno-format-truncation
BASE_CFLAGS := -O2 -std=gnu11 -D_GNU_SOURCE -Isrc $(WARN_FLAGS)
CFLAGS      := $(BASE_CFLAGS) $(GTK_CFLAGS)
LDFLAGS     := $(GTK_LIBS) -lm -lpthread

TARGET      := task-detective
BUILD       := build

CORE_SRCS := src/desktop_db.c \
             src/proc_scanner.c \
             src/grouper.c \
             src/anomaly.c \
             src/proc_control.c

UI_SRCS   := src/theme.c \
             src/widgets.c \
             src/ui.c \
             src/main.c

SRCS      := $(CORE_SRCS) $(UI_SRCS)
OBJS      := $(patsubst src/%.c,$(BUILD)/%.o,$(SRCS))
DEPS      := $(OBJS:.o=.d)

TEST_TARGET      := $(BUILD)/test_taskdetective
ASAN_TEST_TARGET := $(BUILD)/test_taskdetective_asan
TEST_SRCS        := tests/test_taskdetective.c $(CORE_SRCS)

.PHONY: all clean test asan-test run install-desktop

all: $(TARGET)

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/%.o: src/%.c | $(BUILD)
	$(CC) $(CFLAGS) -MMD -MP -c $< -o $@

$(TARGET): $(OBJS)
	$(CC) $(OBJS) -o $(TARGET) $(LDFLAGS)

$(TEST_TARGET): $(TEST_SRCS) | $(BUILD)
	$(CC) $(BASE_CFLAGS) $(TEST_SRCS) -o $(TEST_TARGET) -lm

test: $(TEST_TARGET)
	./$(TEST_TARGET)

$(ASAN_TEST_TARGET): $(TEST_SRCS) | $(BUILD)
	$(CC) -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -std=gnu11 -D_GNU_SOURCE -Isrc $(WARN_FLAGS) $(TEST_SRCS) -o $(ASAN_TEST_TARGET) -lm

asan-test: $(ASAN_TEST_TARGET)
	./$(ASAN_TEST_TARGET)

run: $(TARGET)
	./$(TARGET)

install-desktop: $(TARGET)
	chmod +x run.sh
	mkdir -p "$(HOME)/.local/share/applications" "$(HOME)/.local/share/icons/hicolor/scalable/apps"
	cp assets/task-detective.svg "$(HOME)/.local/share/icons/hicolor/scalable/apps/task-detective.svg"
	sed "s|^Exec=.*|Exec=\"$(CURDIR)/run.sh\"|" task-detective.desktop > "$(HOME)/.local/share/applications/task-detective.desktop"
	chmod +x "$(HOME)/.local/share/applications/task-detective.desktop"
	-update-desktop-database "$(HOME)/.local/share/applications" 2>/dev/null || true
	-gtk-update-icon-cache -f -t "$(HOME)/.local/share/icons/hicolor" 2>/dev/null || true

clean:
	rm -rf $(BUILD) $(TARGET)

-include $(DEPS)
