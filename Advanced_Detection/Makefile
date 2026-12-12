.RECIPEPREFIX = >
CC = gcc
CFLAGS = -Wall -Wextra -std=gnu11 -g

# Person 6: advanced detection. Uses the engine from ../Basic_Detection (Person 5).
BUILD = build
BASIC = ../Basic_Detection
DET_SRCS = $(BASIC)/detection.c $(BASIC)/detect_basic.c detect_advanced.c

all: $(BUILD)/test_detection.exe

$(BUILD):
> mkdir -p $(BUILD)

$(BUILD)/test_detection.exe: test_detection.c $(DET_SRCS) $(BASIC)/detection.h | $(BUILD)
> $(CC) $(CFLAGS) -I$(BASIC) -o $@ test_detection.c $(DET_SRCS)

test: $(BUILD)/test_detection.exe
> ./$(BUILD)/test_detection.exe

clean:
> rm -rf $(BUILD)

.PHONY: all test clean
