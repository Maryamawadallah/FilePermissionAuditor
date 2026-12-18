# File Permission Auditor — root build
#
# Every module keeps its sources in <module>/src and its tests in <module>/tests.
# This Makefile wires them together in the pipeline order:
#   scanner -> metadata -> permissions -> detection -> risk -> report -> audit -> GUI

CC       ?= gcc
CFLAGS   ?= -Wall -Wextra -std=gnu11 -g
CPPFLAGS += -I01-02_scanner/src \
            -I03-04_metadata_permissions/src \
            -I05-06_detection/src \
            -I07-08_risk_report/src

BUILD := build

SCANNER := 01-02_scanner
META    := 03-04_metadata_permissions
DET     := 05-06_detection
RISK    := 07-08_risk_report
GUI     := 09-10_gui

SCANNER_SRCS  := $(SCANNER)/src/scanner.c $(SCANNER)/src/file_system.c \
                 $(META)/src/metadata.c $(META)/src/permission_analyzer.c
CLASSIFY_SRCS := $(SCANNER)/src/classify_paths.c $(SCANNER)/src/file_system.c
META_SRCS     := $(META)/src/metadata.c $(SCANNER)/src/file_system.c
PERM_SRCS     := $(META)/src/permission_analyzer.c
DET_SRCS      := $(DET)/src/detection.c $(DET)/src/detect_basic.c $(DET)/src/detect_advanced.c
RISK_SRCS     := $(RISK)/src/risk.c
ANCESTOR_SRCS := $(RISK)/src/ancestor_exposure.c
REPORT_SRCS   := $(RISK)/src/report.c
AUDIT_LIB_SRCS := $(RISK)/src/audit.c $(ANCESTOR_SRCS) $(RISK_SRCS) $(REPORT_SRCS) \
                  $(META_SRCS) $(PERM_SRCS) $(DET_SRCS)
AUDIT_SRCS    := $(AUDIT_LIB_SRCS) $(RISK)/src/audit_cli.c

BINS := $(BUILD)/scanner $(BUILD)/classify_paths \
        $(BUILD)/test_file_system $(BUILD)/test_metadata \
        $(BUILD)/test_permissions $(BUILD)/test_special_permissions \
        $(BUILD)/test_basic $(BUILD)/test_detection $(BUILD)/test_risk \
        $(BUILD)/test_report $(BUILD)/audit

all: $(BINS)

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/scanner: $(SCANNER_SRCS) | $(BUILD)
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ $(SCANNER_SRCS)

$(BUILD)/classify_paths: $(CLASSIFY_SRCS) | $(BUILD)
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ $(CLASSIFY_SRCS)

$(BUILD)/test_file_system: $(SCANNER)/tests/test_file_system.c \
                           $(SCANNER)/src/file_system.c | $(BUILD)
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ \
		$(SCANNER)/tests/test_file_system.c $(SCANNER)/src/file_system.c

$(BUILD)/test_metadata: $(META)/tests/test_metadata.c $(META_SRCS) | $(BUILD)
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ $(META)/tests/test_metadata.c $(META_SRCS)

$(BUILD)/test_permissions: $(META)/tests/test_permission_analyzer.c \
                           $(PERM_SRCS) | $(BUILD)
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ \
		$(META)/tests/test_permission_analyzer.c $(PERM_SRCS)

$(BUILD)/test_special_permissions: $(META)/tests/test_special_permissions.c \
                                   $(PERM_SRCS) | $(BUILD)
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ \
		$(META)/tests/test_special_permissions.c $(PERM_SRCS)

$(BUILD)/test_basic: $(DET)/tests/test_basic.c \
                     $(DET)/src/detection.c $(DET)/src/detect_basic.c | $(BUILD)
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ \
		$(DET)/tests/test_basic.c $(DET)/src/detection.c $(DET)/src/detect_basic.c

$(BUILD)/test_detection: $(DET)/tests/test_detection.c $(DET_SRCS) | $(BUILD)
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ $(DET)/tests/test_detection.c $(DET_SRCS)

$(BUILD)/test_risk: $(RISK)/tests/test_risk.c $(RISK_SRCS) $(DET_SRCS) | $(BUILD)
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ \
		$(RISK)/tests/test_risk.c $(RISK_SRCS) $(DET_SRCS)

$(BUILD)/test_report: $(RISK)/tests/test_report.c $(AUDIT_LIB_SRCS) | $(BUILD)
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ \
		$(RISK)/tests/test_report.c $(AUDIT_LIB_SRCS)

$(BUILD)/audit: $(AUDIT_SRCS) | $(BUILD)
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ $(AUDIT_SRCS)

test: $(BINS)
	@echo "== file system =="; ./$(BUILD)/test_file_system
	@echo "== metadata ==";    ./$(BUILD)/test_metadata
	@echo "== permissions =="; ./$(BUILD)/test_permissions
	@echo "== special permissions =="; ./$(BUILD)/test_special_permissions
	@echo "== basic detection =="; ./$(BUILD)/test_basic
	@echo "== detection ==";  ./$(BUILD)/test_detection
	@echo "== risk ==";       ./$(BUILD)/test_risk
	@echo "== report ==";     ./$(BUILD)/test_report
	@echo "== scanner integration =="; \
		sh $(SCANNER)/tests/run_scanner_test.sh ./$(BUILD)/scanner ./$(BUILD)/classify_paths
	@echo "P1-P8 TESTS PASSED"

test-scanner: $(BUILD)/scanner $(BUILD)/classify_paths
	sh $(SCANNER)/tests/run_scanner_test.sh ./$(BUILD)/scanner ./$(BUILD)/classify_paths

test-file-system: $(BUILD)/test_file_system
	./$(BUILD)/test_file_system

test-metadata: $(BUILD)/test_metadata
	./$(BUILD)/test_metadata

test-permissions: $(BUILD)/test_permissions $(BUILD)/test_special_permissions
	./$(BUILD)/test_permissions
	./$(BUILD)/test_special_permissions

test-basic: $(BUILD)/test_basic
	./$(BUILD)/test_basic

test-detection: $(BUILD)/test_detection
	./$(BUILD)/test_detection

test-risk: $(BUILD)/test_risk $(BUILD)/test_report $(BUILD)/audit
	./$(BUILD)/test_risk
	./$(BUILD)/test_report
	sh $(RISK)/tests/test_audit.sh ./$(BUILD)/audit

test-report: $(BUILD)/test_report
	./$(BUILD)/test_report

test-audit: $(BUILD)/audit
	sh $(RISK)/tests/test_audit.sh ./$(BUILD)/audit

test-gui: $(BUILD)/audit
	python3 $(GUI)/test_backend.py

test-all: test test-detection test-risk test-gui
	@echo "ALL PROJECT TESTS PASSED (Persons 1-10)"

clean:
	rm -rf $(BUILD)

.PHONY: all test test-scanner test-file-system test-metadata test-permissions \
        test-basic test-detection test-risk test-report test-audit test-gui \
        test-all clean
