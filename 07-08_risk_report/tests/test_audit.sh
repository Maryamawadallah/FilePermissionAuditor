#!/bin/sh
# End-to-end test of the integrated scan (Persons 1-7).
# Builds folders with known permissions, runs the auditor on them and checks
# the totals, the order, the filters, hostile file names and the errors.
#
#   sh tests/test_audit.sh ./build/audit.exe

set -eu

AUDIT=${1:-./build/audit.exe}

if [ ! -x "$AUDIT" ]; then
    echo "FAIL: $AUDIT not found (run make first)"
    exit 1
fi

# /tmp on purpose: the detection rules treat SUID/SGID files in /tmp as suspicious.
WORK=$(mktemp -d /tmp/audit_test.XXXXXX)
trap 'chmod -R u+rwx "$WORK" 2>/dev/null || true; rm -rf "$WORK"' EXIT

PASSED=0
FAILED=0

pass() { PASSED=$((PASSED + 1)); echo "PASS: $1"; }
fail() { FAILED=$((FAILED + 1)); echo "FAIL: $1"; }

# expect_match "what" "text" "regex"
expect_match() {
    if printf '%s\n' "$2" | grep -Eq -- "$3"; then
        pass "$1"
    else
        fail "$1"
        printf '%s\n' "$2" | sed 's/^/      | /'
    fi
}

# expect_no_match "what" "text" "regex"
expect_no_match() {
    if printf '%s\n' "$2" | grep -Eq -- "$3"; then
        fail "$1"
        printf '%s\n' "$2" | sed 's/^/      | /'
    else
        pass "$1"
    fi
}

# expect_count "what" "text" "regex" N   (number of matching lines)
expect_count() {
    got=$(printf '%s\n' "$2" | grep -Ec -- "$3" || true)
    if [ "$got" -eq "$4" ]; then
        pass "$1"
    else
        fail "$1 (expected $4, got $got)"
    fi
}

umask 022

# ---------------------------------------------------------------------------
# Tree 1: one file of every kind. As a normal owner (not root) the scores are:
#   run.sh 0777 B001+A004 = 70 HIGH      world.txt 0666 B001 = 40 MEDIUM
#   suid_tool 4755 B003+A002 = 70 HIGH   sgid_tool 2755 B004+A002 = 60 MEDIUM
#   id_rsa 0644 A005+C03 = 70 HIGH       open_dir 0777 B001+A003 = 65 MEDIUM
#   shared 1777 B002 = 10 LOW            team 2775 B005 = 10 LOW
# ---------------------------------------------------------------------------
T="$WORK/tree"
mkdir -p "$T/shared" "$T/open_dir" "$T/team" "$T/home_like/.ssh"
: > "$T/ok.txt"
: > "$T/world.txt"
: > "$T/run.sh"
: > "$T/suid_tool"
: > "$T/sgid_tool"
: > "$T/home_like/.ssh/id_rsa"

# Running as root would make everything root-owned and change some scores, so
# give the files an ordinary owner first. chown clears SUID/SGID, so chmod
# comes after it.
if [ "$(id -u)" -eq 0 ]; then
    chown -R 12345:12345 "$T"
fi

chmod 644  "$T/ok.txt"
chmod 666  "$T/world.txt"
chmod 777  "$T/run.sh"
chmod 4755 "$T/suid_tool"
chmod 2755 "$T/sgid_tool"
chmod 644  "$T/home_like/.ssh/id_rsa"
chmod 1777 "$T/shared"
chmod 777  "$T/open_dir"
chmod 2775 "$T/team"
ln -s run.sh "$T/link_to_run"      # a symlink: counted, never scored

OUT=$("$AUDIT" --no-color "$T")

echo "== summary totals =="
expect_match "entries counted"   "$OUT" '^Entries assessed : 13 \(files 6, directories 6, symlinks 1, other 0\)$'
expect_match "no read errors"    "$OUT" '^Unreadable paths : 0$'
expect_match "3 HIGH"            "$OUT" '^  HIGH +3$'
expect_match "3 MEDIUM"          "$OUT" '^  MEDIUM +3$'
expect_match "2 LOW"             "$OUT" '^  LOW +2$'
expect_match "5 NONE"            "$OUT" '^  NONE +5$'
expect_match "dangerous = 6"     "$OUT" '^Dangerous \(MEDIUM \+ HIGH\): 6$'
expect_match "overall HIGH"      "$OUT" '^Overall risk: HIGH \(highest score 70\)$'
expect_match "rule hits B001"    "$OUT" '^  B001 .* 3$'
expect_match "rule hits A002"    "$OUT" '^  A002 .* 2$'

echo "== every file got the expected score =="
expect_match "run.sh"      "$OUT" '^HIGH +70 .*/tree/run\.sh$'
expect_match "suid_tool"   "$OUT" '^HIGH +70 .*/tree/suid_tool$'
expect_match "id_rsa"      "$OUT" '^HIGH +70 .*/tree/home_like/\.ssh/id_rsa$'
expect_match "open_dir"    "$OUT" '^MEDIUM +65 .*/tree/open_dir$'
expect_match "sgid_tool"   "$OUT" '^MEDIUM +60 .*/tree/sgid_tool$'
expect_match "world.txt"   "$OUT" '^MEDIUM +40 .*/tree/world\.txt$'
expect_match "shared"      "$OUT" '^LOW +10 .*/tree/shared$'
expect_match "team"        "$OUT" '^LOW +10 .*/tree/team$'
expect_no_match "clean file is not listed"  "$OUT" '/tree/ok\.txt'
expect_no_match "symlink is not listed"     "$OUT" '/tree/link_to_run'

echo "== order =="
if printf '%s\n' "$OUT" | awk '
        /^=== Risk Summary/ { exit }
        /^(HIGH|MEDIUM|LOW) / { if (seen && $2 > previous) bad = 1; previous = $2; seen = 1 }
        END { exit bad }'; then
    pass "highest score first"
else
    fail "highest score first"
fi

echo "== filters =="
OUT_HIGH=$("$AUDIT" --no-color --min high "$T")
expect_count "--min high lists 3"      "$OUT_HIGH" '^(HIGH|MEDIUM|LOW|NONE) ' 3
expect_count "--min high only HIGH"    "$OUT_HIGH" '^HIGH ' 3

OUT_TOP=$("$AUDIT" --no-color --top 2 "$T")
expect_count "--top 2 lists 2"         "$OUT_TOP" '^(HIGH|MEDIUM|LOW|NONE) ' 2
expect_match "--top says what is left" "$OUT_TOP" '^\.\.\. 6 more not shown'

OUT_ALL=$("$AUDIT" --no-color --all "$T")
expect_count "--all lists all 13"      "$OUT_ALL" '^(HIGH|MEDIUM|LOW|NONE) ' 13
expect_match "--all lists clean file"  "$OUT_ALL" '^NONE +0 .*/tree/ok\.txt$'

echo "== --explain =="
OUT_EXPLAIN=$("$AUDIT" --no-color --explain --min high "$T")
expect_match "world-writable points"   "$OUT_EXPLAIN" '^ +B001 +\+40 +World-writable$'
expect_match "executable add-on"       "$OUT_EXPLAIN" '^ +A004 +\+30 +World-writable executable$'
expect_match "open key adjustment"     "$OUT_EXPLAIN" '^ +C03 +\+25 '

echo "== ancestor directory exposure =="
ANC="$WORK/ancestor"
mkdir -p "$ANC/exposed/open" "$ANC/sticky/shared" "$ANC/safe/sub" \
         "$ANC/boundary/inside"
: > "$ANC/exposed/open/secret.txt"
: > "$ANC/sticky/shared/secret.txt"
: > "$ANC/safe/sub/secret.txt"
: > "$ANC/boundary/inside/secret.txt"
chmod 777  "$ANC/exposed/open"
chmod 1777 "$ANC/sticky/shared"
chmod 777  "$ANC/boundary"
chmod 755  "$ANC/exposed" "$ANC/sticky" "$ANC/safe" \
           "$ANC/safe/sub" "$ANC/boundary/inside"
chmod 644  "$ANC/exposed/open/secret.txt" "$ANC/sticky/shared/secret.txt" \
           "$ANC/safe/sub/secret.txt" "$ANC/boundary/inside/secret.txt"
OUT_EXPOSED=$("$AUDIT" --no-color --explain "$ANC/exposed")
expect_match "A010 factor line"      "$OUT_EXPOSED" '^ +A010 +\+20 +World-writable parent directory$'
expect_match "exposed file LOW 20"   "$OUT_EXPOSED" '^LOW +20 .*/exposed/open/secret\.txt$'
expect_count "A010 reported once"    "$OUT_EXPOSED" '^ +A010 +\+[0-9]+ ' 1
OUT_STICKY=$("$AUDIT" --no-color --all "$ANC/sticky")
expect_no_match "sticky parent not exposed" "$OUT_STICKY" 'A010'
expect_match "sticky file clean"     "$OUT_STICKY" '^NONE +0 .*/sticky/shared/secret\.txt$'
OUT_SAFE=$("$AUDIT" --no-color --all "$ANC/safe")
expect_no_match "safe parents not exposed" "$OUT_SAFE" 'A010'
expect_match "safe file clean"       "$OUT_SAFE" '^NONE +0 .*/safe/sub/secret\.txt$'
OUT_BOUNDARY=$("$AUDIT" --no-color --all "$ANC/boundary/inside")
expect_no_match "outside ancestor ignored" "$OUT_BOUNDARY" 'A010'
expect_match "boundary file clean"   "$OUT_BOUNDARY" '^NONE +0 .*/boundary/inside/secret\.txt$'

echo "== --csv / --report (Person 8) =="
CSV_OUT="$WORK/report.csv"
TXT_OUT="$WORK/report.txt"
"$AUDIT" --no-color --csv "$CSV_OUT" --report "$TXT_OUT" "$T" >/dev/null
[ -f "$CSV_OUT" ] && pass "CSV file is created" || fail "CSV file is created"
[ -f "$TXT_OUT" ] && pass "text report is created" || fail "text report is created"
CSV_LINES=$(wc -l < "$CSV_OUT" | tr -d ' ')
[ "$CSV_LINES" -eq 9 ] && pass "CSV has header + 8 rows" || fail "CSV has header + 8 rows (got $CSV_LINES)"
expect_match "CSV header"      "$(head -n 1 "$CSV_OUT")" '^"path","type","permissions_symbolic","permissions_octal","uid","gid","size","score","level","rule_ids","findings","recommendations"$'
expect_match "CSV run.sh row"  "$(cat "$CSV_OUT")" '/tree/run\.sh","file","rwxrwxrwx","0777".*"70","HIGH","B001; A004"'
expect_no_match "CSV has no clean file" "$(cat "$CSV_OUT")" '/tree/ok\.txt'
expect_match "report has Scan Summary" "$(cat "$TXT_OUT")" '^== Scan Summary ==$'
expect_match "report dangerous = 6"    "$(cat "$TXT_OUT")" '^Dangerous \(MEDIUM \+ HIGH\): 6$'
expect_match "report file section"     "$(cat "$TXT_OUT")" '^\[HIGH 70\] .*/tree/run\.sh$'
expect_match "report score breakdown"  "$(cat "$TXT_OUT")" '^  Score: B001 \+40 A004 \+30 = 70$'
rc=0
"$AUDIT" --no-color --csv /no/such/dir/out.csv "$T" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 1 ] && pass "bad --csv path -> exit 1" || fail "bad --csv path -> exit 1 (rc=$rc)"
rc=0
"$AUDIT" --no-color --csv >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 1 ] && pass "--csv without value -> exit 1" || fail "--csv without value -> exit 1 (rc=$rc)"

# ---------------------------------------------------------------------------
# File names are chosen by whoever made the file: the output must stay safe.
# ---------------------------------------------------------------------------
echo "== hostile file names =="
T4="$WORK/hostile"
mkdir -p "$T4"
ESC_NAME=$(printf 'evil\033[2Jname')
NL_NAME=$(printf 'two\nlines')
: > "$T4/$ESC_NAME"
: > "$T4/$NL_NAME"
chmod 666 "$T4/$ESC_NAME" "$T4/$NL_NAME"

OUT_HOSTILE=$("$AUDIT" --no-color "$T4")
ESC_BYTE=$(printf '\033')
if printf '%s' "$OUT_HOSTILE" | grep -q -- "$ESC_BYTE"; then
    fail "no raw escape character in the output"
else
    pass "no raw escape character in the output"
fi
expect_match "escape shown as text"  "$OUT_HOSTILE" 'evil\\x1b\[2Jname'
expect_match "newline shown as text" "$OUT_HOSTILE" 'two\\x0alines'
expect_match "both files found"      "$OUT_HOSTILE" '^Dangerous \(MEDIUM \+ HIGH\): 2$'

# ---------------------------------------------------------------------------
echo "== a clean folder =="
T5="$WORK/clean"
mkdir -p "$T5"
: > "$T5/a.txt"
chmod 644 "$T5/a.txt"
OUT_CLEAN=$("$AUDIT" --no-color "$T5")
expect_match "overall NONE"     "$OUT_CLEAN" '^Overall risk: NONE \(highest score 0\)$'
expect_match "nothing listed"   "$OUT_CLEAN" '^Nothing to list at level LOW or above\.$'
expect_match "nothing dangerous" "$OUT_CLEAN" '^Dangerous \(MEDIUM \+ HIGH\): 0$'

# ---------------------------------------------------------------------------
# /proc and /sys are kernel views: many files there are world-writable on
# purpose, so a scan of / would drown the real findings. They are skipped
# unless the scan starts inside them or --include-pseudo is given.
# ---------------------------------------------------------------------------
echo "== kernel views (/proc, /sys) =="
if [ -d /proc/1 ]; then
    OUT_PROC=$("$AUDIT" --no-color --min high /proc 2>/dev/null)
    expect_no_match "a scan that starts at /proc is not skipped" "$OUT_PROC" '^Skipped'
    expect_match    "...and it really read /proc"                "$OUT_PROC" '^Entries assessed : [0-9]{3,} '
fi

if [ "${AUDIT_TEST_ROOT_SCAN:-0}" = 1 ] && [ -d /proc ] && [ -d /sys ]; then
    OUT_SLASH=$("$AUDIT" --no-color --min medium / 2>/dev/null)
    expect_match    "/proc is skipped when scanning /"  "$OUT_SLASH" '^Skipped          : /proc '
    expect_match    "/sys is skipped when scanning /"   "$OUT_SLASH" '^Skipped          : /sys '
    expect_no_match "nothing is listed from /proc"      "$OUT_SLASH" '^(HIGH|MEDIUM|LOW) .* /proc/'
else
    echo "SKIP: scan of / (slow). Run: make test-full"
fi

# ---------------------------------------------------------------------------
echo "== errors =="
rc=0
"$AUDIT" "$WORK/does_not_exist" >/dev/null 2>"$WORK/err" || rc=$?
if [ "$rc" -eq 1 ] && grep -q "No such file" "$WORK/err"; then
    pass "missing path -> exit 1"
else
    fail "missing path -> exit 1 (rc=$rc)"
fi

rc=0
"$AUDIT" "$T/ok.txt" >/dev/null 2>"$WORK/err" || rc=$?
if [ "$rc" -eq 1 ] && grep -q "Not a directory" "$WORK/err"; then
    pass "a file instead of a folder -> exit 1"
else
    fail "a file instead of a folder -> exit 1 (rc=$rc)"
fi

rc=0
"$AUDIT" --min bogus "$T" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 1 ] && pass "bad --min value -> exit 1" || fail "bad --min value -> exit 1 (rc=$rc)"

rc=0
"$AUDIT" --top 0 "$T" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 1 ] && pass "bad --top value -> exit 1" || fail "bad --top value -> exit 1 (rc=$rc)"

rc=0
"$AUDIT" --nonsense "$T" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 1 ] && pass "unknown option -> exit 1" || fail "unknown option -> exit 1 (rc=$rc)"

# ---------------------------------------------------------------------------
if [ "$(id -u)" -eq 0 ]; then
    echo "== root-owned SUID file (root only) =="
    T2="$WORK/rootowned"
    mkdir -p "$T2"
    : > "$T2/suid_root"
    chmod 4755 "$T2/suid_root"
    OUT_ROOT=$("$AUDIT" --no-color --explain "$T2")
    expect_match "root-owned SUID in /tmp is 80" "$OUT_ROOT" '^HIGH +80 .*/suid_root$'
    expect_match "C01 applied"                   "$OUT_ROOT" '^ +C01 +\+10 '
else
    echo "== unreadable folder (normal user only) =="
    T3="$WORK/locked_case"
    mkdir -p "$T3/locked"
    chmod 000 "$T3/locked"
    OUT_LOCKED=$("$AUDIT" --no-color -v "$T3" 2>"$WORK/err")
    expect_match "error counted"        "$OUT_LOCKED" '^Unreadable paths : 1$'
    if grep -q "Permission denied" "$WORK/err"; then
        pass "-v names the unreadable path"
    else
        fail "-v names the unreadable path"
    fi
fi

echo
echo "Result: $PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]
