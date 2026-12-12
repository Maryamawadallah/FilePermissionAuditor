.RECIPEPREFIX = >
CC = gcc
CFLAGS = -Wall -Wextra -std=gnu11 -g

# Person 5: basic detection (World-Writable, SUID, SGID).
BUILD = build

all: $(BUILD)/test_basic.exe

$(BUILD):
> mkdir -p $(BUILD)

$(BUILD)/test_basic.exe: test_basic.c detection.c detect_basic.c detection.h | $(BUILD)
> $(CC) $(CFLAGS) -o $@ test_basic.c detection.c detect_basic.c

test: $(BUILD)/test_basic.exe
> ./$(BUILD)/test_basic.exe

clean:
> rm -rf $(BUILD)

.PHONY: all test clean
