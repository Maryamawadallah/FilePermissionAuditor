.RECIPEPREFIX = >
CC = gcc
CFLAGS = -Wall -Wextra -std=gnu11 -g

# Persons 7-8. This folder sits next to the other numbered team folders:
# 01-02 scanner, 03-04 metadata/permissions, 05-06 detection.
# Their files are only read, never changed.
BUILD = build
SRC   = src
TESTS = tests
P12   = ../01-02_scanner/src
P34   = ../03-04_metadata_permissions/src
DET   = ../05-06_detection

INCLUDES = -I$(SRC) -I$(P12) -I$(P34) -I$(DET)
HEADERS  = $(wildcard $(SRC)/*.h $(P12)/*.h $(P34)/*.h $(DET)/*.h)

TEAM_SRCS = $(P12)/file_system.c $(P34)/metadata.c $(P34)/permission_analyzer.c
DET_SRCS  = $(DET)/detection.c $(DET)/detect_basic.c $(DET)/detect_advanced.c
RISK_SRCS = $(SRC)/risk.c
REPORT_SRCS = $(SRC)/report.c

all: $(BUILD)/audit.exe

$(BUILD):
> mkdir -p $(BUILD)

$(BUILD)/audit.exe: $(SRC)/audit.c $(SRC)/audit_cli.c $(RISK_SRCS) $(REPORT_SRCS) $(TEAM_SRCS) $(DET_SRCS) $(HEADERS) | $(BUILD)
> $(CC) $(CFLAGS) $(INCLUDES) -o $@ $(SRC)/audit.c $(SRC)/audit_cli.c $(RISK_SRCS) $(REPORT_SRCS) $(TEAM_SRCS) $(DET_SRCS)

$(BUILD)/test_report.exe: $(TESTS)/test_report.c $(SRC)/audit.c $(RISK_SRCS) $(REPORT_SRCS) $(TEAM_SRCS) $(DET_SRCS) $(HEADERS) | $(BUILD)
> $(CC) $(CFLAGS) $(INCLUDES) -o $@ $(TESTS)/test_report.c $(SRC)/audit.c $(RISK_SRCS) $(REPORT_SRCS) $(TEAM_SRCS) $(DET_SRCS)

$(BUILD)/test_risk.exe: $(TESTS)/test_risk.c $(RISK_SRCS) $(DET_SRCS) $(HEADERS) | $(BUILD)
> $(CC) $(CFLAGS) $(INCLUDES) -o $@ $(TESTS)/test_risk.c $(RISK_SRCS) $(DET_SRCS)

test: $(BUILD)/test_risk.exe $(BUILD)/test_report.exe $(BUILD)/audit.exe
> ./$(BUILD)/test_risk.exe
> ./$(BUILD)/test_report.exe
> sh $(TESTS)/test_audit.sh ./$(BUILD)/audit.exe

# Also scans / once, to check that /proc and /sys are skipped (slower).
test-full: $(BUILD)/test_risk.exe $(BUILD)/test_report.exe $(BUILD)/audit.exe
> ./$(BUILD)/test_risk.exe
> ./$(BUILD)/test_report.exe
> AUDIT_TEST_ROOT_SCAN=1 sh $(TESTS)/test_audit.sh ./$(BUILD)/audit.exe

asan:
> $(MAKE) clean
> $(MAKE) test CFLAGS="-Wall -Wextra -std=gnu11 -g -fsanitize=address,undefined"

clean:
> rm -rf $(BUILD)

.PHONY: all test test-full asan clean
