#!/bin/sh

set -eu

SCANNER=${1:-./build/scanner.exe}
CLASSIFIER=${2:-./build/classify_paths.exe}

if [ ! -x "$SCANNER" ] || [ ! -x "$CLASSIFIER" ]; then
    echo "FAIL: Executable not found"
    exit 1
fi

WORK_DIR=$(mktemp -d)
trap 'rm -rf "$WORK_DIR"' EXIT

TEST_DIR="$WORK_DIR/input"
SCAN_OUTPUT="$WORK_DIR/scan_output.txt"
RESULT="$WORK_DIR/result.txt"

mkdir -p "$TEST_DIR/subdir"

printf "hello\n" > "$TEST_DIR/file.txt"
printf "nested\n" > "$TEST_DIR/subdir/nested.txt"

echo "Running scanner..."
"$SCANNER" "$TEST_DIR" > "$SCAN_OUTPUT"

echo "Running classifier..."
"$CLASSIFIER" < "$SCAN_OUTPUT" > "$RESULT"

check_path() {
    name=$(basename "$1")

    if grep -F "$name" "$RESULT" > /dev/null; then
        echo "PASS: $name"
    else
        echo "FAIL: Missing path: $name"
        cat "$RESULT"
        exit 1
    fi
}

check_path "$TEST_DIR/file.txt"
check_path "$TEST_DIR/subdir"
check_path "$TEST_DIR/subdir/nested.txt"

if grep -F -- "--- Type Summary ---" "$RESULT" > /dev/null; then
    echo "PASS: Type summary generated"
else
    echo "FAIL: Type summary missing"
    exit 1
fi

echo "All scanner integration tests passed."