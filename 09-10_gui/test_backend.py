#!/usr/bin/env python3
"""
Tests for 09-10_gui/backend.py (the part that talks to the C program).
No window is opened, so it also works over SSH / without a display.

    cd FilePermissionAuditor
    python3 09-10_gui/test_backend.py
"""
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import backend  # noqa: E402


def make_tree():
    """A folder with known permissions. Returns its path."""
    root = tempfile.mkdtemp(prefix="gui_test_")
    def put(rel, mode, data="x"):
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(data)
        os.chmod(p, mode)
        return p
    put("ok.txt", 0o644)
    put("world.sh", 0o777)                     # B001 + A004
    put("home/u/.ssh/id_rsa", 0o644)           # A005 (exposed key)
    put("=formula.txt", 0o666)                 # name that a spreadsheet could run
    put("evil\x1b[2Jname", 0o666)              # control character in the name
    os.makedirs(os.path.join(root, "shared"))
    os.chmod(os.path.join(root, "shared"), 0o777)
    os.symlink("/etc/passwd", os.path.join(root, "link"))
    return root


@unittest.skipUnless(backend.backend_ready(), "build the backend first: cd 07-08_risk_report && make")
class BackendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = make_tree()
        cls.result = backend.ScanRunner().run(cls.root)

    @classmethod
    def tearDownClass(cls):
        backend.cleanup(cls.result)
        shutil.rmtree(cls.root, ignore_errors=True)

    def row(self, name):
        return next(r for r in self.result.rows if r.name == name)

    def test_counts(self):
        # root folder + ok.txt + world.sh + home/u/.ssh/id_rsa (+3 dirs) + 2 odd names + shared + link
        self.assertEqual(self.result.entries_assessed, len(self.result.rows))
        self.assertEqual(self.result.symlinks, 1)

    def test_levels(self):
        self.assertEqual(self.row("ok.txt").level, "NONE")
        self.assertEqual(self.row("world.sh").level, "HIGH")      # 40 + 30
        self.assertEqual(self.row("world.sh").score, 70)
        self.assertEqual(self.row("id_rsa").level, "HIGH")        # 45 + 25
        self.assertEqual(self.row("shared").level, "MEDIUM")      # 40 + 25

    def test_permissions_and_owner(self):
        r = self.row("world.sh")
        self.assertEqual((r.octal, r.symbolic), ("0777", "rwxrwxrwx"))
        self.assertEqual(r.owner, backend._name_of_user(os.getuid()))

    def test_symlink_is_not_scored(self):
        self.assertEqual(self.row("link").level, "NONE")

    def test_report_details_match(self):
        found, breakdown = self.result.details[self.row("world.sh").path]
        self.assertEqual([f.rule_id for f in found], ["B001", "A004"])
        self.assertTrue(found[0].why and found[0].fix)
        self.assertTrue(breakdown.endswith("= 70"))

    def test_hostile_names_are_harmless(self):
        names = [r.name for r in self.result.rows]
        self.assertIn("=formula.txt", names)
        self.assertIn("evil\\x1b[2Jname", names)                 # escape shown as text
        self.assertFalse(any("\x1b" in r.path for r in self.result.rows))

    def test_every_finding_has_details(self):
        for r in self.result.rows:
            if r.rule_ids:
                self.assertIn(r.path, self.result.details, r.path)

    def test_export(self):
        for kind in ("csv", "txt"):
            out = os.path.join(self.root, "export." + kind)
            backend.export_file(self.result, kind, out)
            self.assertGreater(os.path.getsize(out), 100)
        with open(os.path.join(self.root, "export.csv")) as fh:
            self.assertTrue(fh.readline().startswith('"path","type"'))
        with self.assertRaises(backend.BackendError):
            backend.export_file(self.result, "csv", "/nonexistent_dir/x.csv")


@unittest.skipUnless(backend.backend_ready(), "build the backend first")
class ErrorTests(unittest.TestCase):
    def test_missing_folder(self):
        with self.assertRaises(backend.BackendError):
            backend.ScanRunner().run("/no/such/folder")

    def test_file_instead_of_folder(self):
        with self.assertRaises(backend.BackendError):
            backend.ScanRunner().run(__file__)

    def test_empty_path(self):
        with self.assertRaises(backend.BackendError):
            backend.ScanRunner().run("")

    @unittest.skipIf(os.geteuid() == 0, "root can read everything")
    def test_unreadable_subfolder_is_counted(self):
        root = tempfile.mkdtemp(prefix="gui_test_")
        locked = os.path.join(root, "locked")
        os.mkdir(locked)
        os.chmod(locked, 0)
        try:
            result = backend.ScanRunner().run(root)
            self.assertEqual(result.unreadable, 1)
            backend.cleanup(result)
        finally:
            os.chmod(locked, 0o755)
            shutil.rmtree(root, ignore_errors=True)

    def test_cancel(self):
        runner = backend.ScanRunner()
        out = {}
        t = threading.Thread(target=lambda: out.setdefault("r", runner.run("/usr", True)))
        t.start()
        time.sleep(0.2)
        runner.cancel()
        t.join(30)
        self.assertFalse(t.is_alive())
        # either cancelled in time (None) or the scan was already finished
        if out["r"] is not None:
            backend.cleanup(out["r"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
