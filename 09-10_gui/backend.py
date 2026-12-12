"""
Bridge between the GUI and the C backend (build/audit).

The GUI never scans anything itself. It runs the compiled C program as a
separate process, exactly like you would in a terminal:

    build/audit <folder> --all --top 1 --no-color --csv X.csv --report X.txt

and then reads the two files the C program wrote:
    * the CSV    -> one row per file (path, permissions, uid/gid, score, level, findings)
    * the report -> the "why / how to fix" text and the score breakdown per file
                    (these are not in the CSV)

Nothing here imports tkinter, so this file can be tested without a screen.
"""
import csv
import grp
import os
import pwd
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
AUDIT_EXE = PROJECT_ROOT / "build" / "audit"

LEVELS = ("HIGH", "MEDIUM", "LOW", "NONE")   # NONE = clean (no findings)


class BackendError(Exception):
    """A problem the user should see in a message box."""


# --------------------------------------------------------------------------
# Data classes
# --------------------------------------------------------------------------
@dataclass
class FileRow:
    path: str
    name: str
    type: str
    symbolic: str
    octal: str
    uid: int
    gid: int
    owner: str
    group: str
    size: int
    score: int
    level: str
    rule_ids: list
    findings: list          # finding titles, same order as rule_ids
    recommendations: str


@dataclass
class FindingDetail:
    rule_id: str
    title: str
    why: str = ""
    fix: str = ""


@dataclass
class ScanResult:
    root: str
    rows: list
    seconds: float
    entries_assessed: int = 0
    files: int = 0
    directories: int = 0
    symlinks: int = 0
    others: int = 0
    unreadable: int = 0
    skipped: list = field(default_factory=list)   # e.g. ["/proc", "/sys"]
    details: dict = field(default_factory=dict)   # path -> (list[FindingDetail], "B001 +40 ... = 70")
    csv_path: str = ""
    report_path: str = ""
    tmpdir: str = ""

    # ---- numbers for the dashboard -------------------------------------
    def count_level(self, level):
        return sum(1 for r in self.rows if r.level == level)

    @property
    def total_findings(self):
        return sum(len(r.rule_ids) for r in self.rows)


# --------------------------------------------------------------------------
# Finding and building the C program
# --------------------------------------------------------------------------
def backend_ready():
    return AUDIT_EXE.is_file() and os.access(AUDIT_EXE, os.X_OK)


def build_backend():
    """Run `make` at the project root. Raises BackendError with the real output."""
    if shutil.which("make") is None or shutil.which("gcc") is None:
        raise BackendError(
            "make / gcc are not installed.\nRun: sudo apt install -y build-essential")
    done = subprocess.run(["make"], cwd=PROJECT_ROOT, capture_output=True, text=True)
    if done.returncode != 0 or not backend_ready():
        raise BackendError("Building the C backend failed:\n\n" + (done.stderr or done.stdout)[-1500:])


# --------------------------------------------------------------------------
# Running a scan
# --------------------------------------------------------------------------
class ScanRunner:
    """One scan = one build/audit process. Call run() from a worker thread and
    cancel() from any thread."""

    def __init__(self):
        self._proc = None
        self._cancelled = False

    def cancel(self):
        self._cancelled = True
        if self._proc is not None and self._proc.poll() is None:
            self._proc.terminate()

    def run(self, target, include_pseudo=False):
        if not backend_ready():
            raise BackendError("build/audit was not found.\nBuild it first (run make at the project root).")
        if not target or not os.path.exists(target):
            raise BackendError(f"This path does not exist:\n{target}")
        if not os.path.isdir(target):
            raise BackendError(f"This is a file, not a folder:\n{target}")
        if not os.access(target, os.R_OK | os.X_OK):
            raise BackendError(f"No permission to read this folder:\n{target}")

        tmpdir = tempfile.mkdtemp(prefix="dirscan_")
        csv_path = os.path.join(tmpdir, "scan.csv")
        report_path = os.path.join(tmpdir, "scan.txt")

        # --all   : keep clean files too (so "total scanned" is a real total)
        # --top 1 : print only one entry on the screen (the data is in the files)
        cmd = [str(AUDIT_EXE), "--all", "--top", "1", "--no-color",
               "--csv", csv_path, "--report", report_path]
        if include_pseudo:
            cmd.append("--include-pseudo")
        cmd.append(target)          # list form: no shell, so no quoting problems

        started = time.time()
        self._cancelled = False
        try:
            self._proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                          stderr=subprocess.PIPE, text=True,
                                          errors="replace")
            out, err = self._proc.communicate()
        except OSError as exc:
            shutil.rmtree(tmpdir, ignore_errors=True)
            raise BackendError(f"Could not start build/audit: {exc}")

        if self._cancelled:
            shutil.rmtree(tmpdir, ignore_errors=True)
            return None
        if self._proc.returncode != 0:
            shutil.rmtree(tmpdir, ignore_errors=True)
            raise BackendError((err or out).strip() or f"build/audit failed (code {self._proc.returncode})")

        result = ScanResult(root=target, rows=read_csv(csv_path),
                            seconds=time.time() - started,
                            csv_path=csv_path, report_path=report_path, tmpdir=tmpdir)
        parse_summary(out, result)
        result.details = read_report(report_path)
        return result


# --------------------------------------------------------------------------
# Reading what the C program wrote
# --------------------------------------------------------------------------
def _name_of_user(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def _name_of_group(gid):
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return str(gid)


def _split(text):
    """'B001; A004' -> ['B001', 'A004'] ; '' -> []"""
    return [p for p in text.split("; ") if p] if text else []


def read_csv(path):
    rows = []
    with open(path, newline="", encoding="utf-8", errors="replace") as fh:
        for rec in csv.DictReader(fh):
            uid, gid = int(rec["uid"]), int(rec["gid"])
            full = rec["path"]
            rows.append(FileRow(
                path=full,
                name=os.path.basename(full.rstrip("/")) or full,
                type=rec["type"],
                symbolic=rec["permissions_symbolic"],
                octal=rec["permissions_octal"],
                uid=uid, gid=gid,
                owner=_name_of_user(uid), group=_name_of_group(gid),
                size=int(rec["size"]),
                score=int(rec["score"]),
                level=rec["level"],
                rule_ids=_split(rec["rule_ids"]),
                findings=_split(rec["findings"]),
                recommendations=rec["recommendations"],
            ))
    return rows


_RE_ENTRIES = re.compile(r"Entries assessed\s*:\s*(\d+)\s*\(files (\d+), directories (\d+), "
                         r"symlinks (\d+), other (\d+)\)")
_RE_UNREADABLE = re.compile(r"Unreadable paths\s*:\s*(\d+)")
_RE_SKIPPED = re.compile(r"Skipped\s*:\s*(\S+)")


def parse_summary(stdout, result):
    """Pick the totals out of the 'Risk Summary' block the C program prints."""
    m = _RE_ENTRIES.search(stdout)
    if m:
        (result.entries_assessed, result.files, result.directories,
         result.symlinks, result.others) = map(int, m.groups())
    else:
        result.entries_assessed = len(result.rows)
    m = _RE_UNREADABLE.search(stdout)
    if m:
        result.unreadable = int(m.group(1))
    result.skipped = _RE_SKIPPED.findall(stdout)


_RE_SECTION = re.compile(r"^\[(HIGH|MEDIUM|LOW|NONE) \d+\] (.*)$")
_RE_FINDING = re.compile(r"^  ([A-Z]\d{3}) (.+)$")


def read_report(path):
    """Text report -> {path: ([FindingDetail, ...], 'B001 +40 A004 +30 = 70')}.
    Only files that have findings are kept (clean files have nothing to explain)."""
    details = {}
    current_path, current, last = None, [], None
    breakdown = ""

    def flush():
        if current_path is not None and current:
            details[current_path] = (list(current), breakdown)

    try:
        fh = open(path, encoding="utf-8", errors="replace")
    except OSError:
        return details
    with fh:
        for line in fh:
            line = line.rstrip("\n")
            m = _RE_SECTION.match(line)
            if m:
                flush()
                current_path, current, last, breakdown = m.group(2), [], None, ""
                continue
            if current_path is None:
                continue
            m = _RE_FINDING.match(line)
            if m:
                last = FindingDetail(m.group(1), m.group(2))
                current.append(last)
            elif line.startswith("    Why: ") and last:
                last.why = line[len("    Why: "):]
            elif line.startswith("    Fix: ") and last:
                last.fix = line[len("    Fix: "):]
            elif line.startswith("  Score: "):
                breakdown = line[len("  Score: "):]
        flush()
    return details


# --------------------------------------------------------------------------
# Export
# --------------------------------------------------------------------------
def export_file(result, kind, destination):
    """Copy the CSV (or the text report) that the C program wrote."""
    source = result.csv_path if kind == "csv" else result.report_path
    if not source or not os.path.isfile(source):
        raise BackendError("The scan files are no longer available. Run the scan again.")
    try:
        shutil.copyfile(source, destination)
    except OSError as exc:
        raise BackendError(f"Could not save the file:\n{exc}")


def cleanup(result):
    if result and result.tmpdir:
        shutil.rmtree(result.tmpdir, ignore_errors=True)
