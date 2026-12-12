#!/usr/bin/env python3
"""
Directory Scanner & Permission Analyzer - GUI (Persons 9 and 10)

Run from the project folder:
    python3 09-10_gui/app.py

Structure of this file
    App.__init__        builds the window (header, controls, KPI cards, tabs)
    App.start_scan      runs the C backend in a worker thread (the window never freezes)
    App._poll           the worker talks to the window only through a queue
    App._show_result    fills the KPIs, charts and results table
    App._show_details   the "File Details" panel

All scanning is done by the C program; see backend.py for how it is called.
"""
import os
import queue
import threading
import time
import tkinter as tk
import traceback
from collections import Counter
from tkinter import filedialog, messagebox, ttk
import tkinter.font as tkfont

import matplotlib
matplotlib.use("TkAgg")
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg   # noqa: E402
from matplotlib.figure import Figure                              # noqa: E402

import backend                                                    # noqa: E402

# ---- Dark "security dashboard" theme -------------------------------------
BG, PANEL, PANEL2, BORDER = "#0d1117", "#161b22", "#1c2430", "#30363d"
TEXT, MUTED, ACCENT = "#e6edf3", "#8b949e", "#2f81f7"
LEVEL_COLOR = {"HIGH": "#ff5370", "MEDIUM": "#ffb454", "LOW": "#4fc3f7", "NONE": "#6b7a90"}
LEVEL_RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0}

MAX_TABLE_ROWS = 5000        # a Treeview with 100k rows is slow; the CSV still has everything

COLUMNS = (   # (id, heading, width, anchor)
    ("name", "File name", 150, "w"), ("path", "Full path", 280, "w"),
    ("type", "Type", 70, "w"), ("owner", "Owner", 80, "w"), ("group", "Group", 80, "w"),
    ("octal", "Octal", 60, "center"), ("symbolic", "Symbolic", 90, "center"),
    ("findings", "Security findings", 250, "w"),
    ("score", "Score", 55, "center"), ("level", "Level", 75, "center"),
)

FILTERS = ("With findings", "All", "HIGH", "MEDIUM", "LOW", "NONE")


def pick_font():
    families = set(tkfont.families())
    for name in ("Segoe UI", "DejaVu Sans", "Helvetica", "Arial"):
        if name in families:
            return name
    return "TkDefaultFont"


class KpiCard(tk.Frame):
    """One number with a caption and a colored top edge."""

    def __init__(self, parent, caption, color, font):
        super().__init__(parent, bg=PANEL, highlightbackground=BORDER, highlightthickness=1)
        tk.Frame(self, bg=color, height=3).pack(fill="x")
        self.value = tk.Label(self, text="-", font=(font, 24, "bold"), bg=PANEL, fg=color)
        self.value.pack(padx=14, pady=(8, 0), anchor="w")
        tk.Label(self, text=caption, font=(font, 10), bg=PANEL, fg=MUTED).pack(
            padx=14, pady=(0, 10), anchor="w")

    def set(self, number):
        self.value.config(text="-" if number is None else f"{number:,}")


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Directory Scanner & Permission Analyzer")
        self.geometry("1280x860")
        self.minsize(1000, 680)
        self.configure(bg=BG)
        self.font = pick_font()

        self.runner = backend.ScanRunner()
        self.messages = queue.Queue()     # worker thread -> window
        self.scanning = False
        self.scan_started = 0.0
        self.result = None
        self.sort_col, self.sort_reverse = "score", True

        self._style()
        self._build_header()
        self._build_controls()
        self._build_kpis()
        self._build_tabs()
        self._draw_charts(None)
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(150, self._poll)

    # ------------------------------------------------------------------ UI
    def _style(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        f = self.font
        style.configure(".", background=BG, foreground=TEXT, font=(f, 10))
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=PANEL, foreground=MUTED,
                        padding=(18, 8), font=(f, 10, "bold"), borderwidth=0)
        style.map("TNotebook.Tab", background=[("selected", PANEL2)],
                  foreground=[("selected", TEXT)])
        style.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=TEXT,
                        rowheight=24, borderwidth=0, font=(f, 10))
        style.configure("Treeview.Heading", background=PANEL2, foreground=TEXT,
                        font=(f, 10, "bold"), relief="flat")
        style.map("Treeview", background=[("selected", "#264f78")], foreground=[("selected", "#ffffff")])
        style.map("Treeview.Heading", background=[("active", BORDER)])
        style.configure("TButton", background=PANEL2, foreground=TEXT, padding=(10, 6),
                        borderwidth=1, bordercolor=BORDER, focuscolor=PANEL2)
        style.map("TButton", background=[("active", BORDER), ("disabled", PANEL)],
                  foreground=[("disabled", "#586069")])
        style.configure("Accent.TButton", background=ACCENT, foreground="#ffffff",
                        font=(f, 10, "bold"), bordercolor=ACCENT)
        style.map("Accent.TButton", background=[("active", "#1f6feb"), ("disabled", "#1b3a63")],
                  foreground=[("disabled", "#7d8da3")])
        style.configure("TEntry", fieldbackground=PANEL, foreground=TEXT, insertcolor=TEXT,
                        bordercolor=BORDER, padding=6)
        style.configure("TCombobox", fieldbackground=PANEL, background=PANEL2, foreground=TEXT,
                        arrowcolor=TEXT, bordercolor=BORDER, padding=5)
        style.map("TCombobox", fieldbackground=[("readonly", PANEL)])
        style.configure("TCheckbutton", background=BG, foreground=MUTED)
        style.map("TCheckbutton", background=[("active", BG)])
        style.configure("Horizontal.TProgressbar", troughcolor=PANEL, background=ACCENT,
                        bordercolor=BORDER, lightcolor=ACCENT, darkcolor=ACCENT)
        style.configure("Vertical.TScrollbar", background=PANEL2, troughcolor=PANEL,
                        bordercolor=PANEL, arrowcolor=MUTED)
        style.configure("Horizontal.TScrollbar", background=PANEL2, troughcolor=PANEL,
                        bordercolor=PANEL, arrowcolor=MUTED)
        self.option_add("*TCombobox*Listbox.background", PANEL2)
        self.option_add("*TCombobox*Listbox.foreground", TEXT)
        self.option_add("*TCombobox*Listbox.selectBackground", ACCENT)

    def _build_header(self):
        head = tk.Frame(self, bg=BG)
        head.pack(fill="x", padx=20, pady=(16, 6))
        tk.Label(head, text="◆ Directory Scanner & Permission Analyzer",
                 font=(self.font, 19, "bold"), bg=BG, fg=TEXT).pack(anchor="w")
        tk.Label(head, text="Scans a folder, reads every file's permissions, detects risky "
                            "settings (world-writable, SUID/SGID, exposed keys) and scores each file.",
                 font=(self.font, 10), bg=BG, fg=MUTED).pack(anchor="w", pady=(2, 0))

    def _build_controls(self):
        bar = tk.Frame(self, bg=BG)
        bar.pack(fill="x", padx=20, pady=(8, 0))
        # right-hand buttons are packed first, so the expanding entry cannot squeeze them out
        self.export_btn = ttk.Button(bar, text="Export Report (CSV)", state="disabled",
                                     command=lambda: self.export("csv"))
        self.export_btn.pack(side="right")
        self.export_txt_btn = ttk.Button(bar, text="Text report", state="disabled",
                                         command=lambda: self.export("txt"))
        self.export_txt_btn.pack(side="right", padx=(0, 6))
        tk.Label(bar, text="Directory", bg=BG, fg=MUTED).pack(side="left")
        self.dir_var = tk.StringVar(value=os.path.expanduser("~"))
        entry = ttk.Entry(bar, textvariable=self.dir_var, width=20)
        entry.pack(side="left", padx=8, fill="x", expand=True)
        entry.bind("<Return>", lambda _e: self.start_scan())
        ttk.Button(bar, text="Browse\u2026", command=self._browse).pack(side="left")
        self.pseudo_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(bar, text="include /proc, /sys", variable=self.pseudo_var).pack(
            side="left", padx=10)
        self.scan_btn = ttk.Button(bar, text="\u25B6  Start Scan", style="Accent.TButton",
                                   command=self.start_scan)
        self.scan_btn.pack(side="left", padx=(4, 4))
        self.cancel_btn = ttk.Button(bar, text="Cancel", command=self.cancel_scan, state="disabled")
        self.cancel_btn.pack(side="left")

        status = tk.Frame(self, bg=BG)
        status.pack(fill="x", padx=20, pady=(10, 0))
        self.status = tk.Label(status, text="Ready. Choose a folder and press Start Scan.",
                               bg=BG, fg=MUTED, anchor="w", font=(self.font, 10))
        self.status.pack(fill="x")
        self.progress = ttk.Progressbar(status, mode="indeterminate", length=200)
        self.progress.pack(fill="x", pady=(5, 0))

    def _build_kpis(self):
        row = tk.Frame(self, bg=BG)
        row.pack(fill="x", padx=20, pady=(12, 4))
        specs = (("Total scanned", ACCENT), ("High-risk files", LEVEL_COLOR["HIGH"]),
                 ("Medium-risk files", LEVEL_COLOR["MEDIUM"]), ("Low-risk files", LEVEL_COLOR["LOW"]),
                 ("Security findings", "#b392f0"))
        self.cards = []
        for i, (caption, color) in enumerate(specs):
            card = KpiCard(row, caption, color, self.font)
            card.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 8, 0))
            row.columnconfigure(i, weight=1, uniform="kpi")
            self.cards.append(card)

    def _build_tabs(self):
        tabs = ttk.Notebook(self)
        tabs.pack(fill="both", expand=True, padx=20, pady=(8, 16))
        dash = tk.Frame(tabs, bg=PANEL2)
        results = tk.Frame(tabs, bg=PANEL2)
        tabs.add(dash, text="  Dashboard  ")
        tabs.add(results, text="  Results  ")
        self.tabs = tabs

        # -- Dashboard: three charts in one figure --
        self.figure = Figure(facecolor=PANEL2)
        self.canvas = FigureCanvasTkAgg(self.figure, master=dash)
        self.canvas.get_tk_widget().configure(bg=PANEL2, highlightthickness=0)
        self.canvas.get_tk_widget().pack(fill="both", expand=True, padx=8, pady=8)

        # -- Results: filter bar, table, details --
        top = tk.Frame(results, bg=PANEL2)
        top.pack(fill="x", padx=10, pady=(10, 6))
        tk.Label(top, text="Show", bg=PANEL2, fg=MUTED).pack(side="left")
        self.filter_var = tk.StringVar(value=FILTERS[0])
        combo = ttk.Combobox(top, textvariable=self.filter_var, values=FILTERS,
                             state="readonly", width=14)
        combo.pack(side="left", padx=(6, 14))
        combo.bind("<<ComboboxSelected>>", lambda _e: self._refresh_table())
        tk.Label(top, text="Search", bg=PANEL2, fg=MUTED).pack(side="left")
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_a: self._refresh_table())
        ttk.Entry(top, textvariable=self.search_var, width=34).pack(side="left", padx=6)
        self.count_label = tk.Label(top, text="", bg=PANEL2, fg=MUTED)
        self.count_label.pack(side="right")

        pane = tk.PanedWindow(results, orient="vertical", bg=PANEL2, sashwidth=6, bd=0)
        pane.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        table_frame = tk.Frame(pane, bg=PANEL)
        self.tree = ttk.Treeview(table_frame, columns=[c[0] for c in COLUMNS],
                                 show="headings", selectmode="browse", height=6)
        for cid, heading, width, anchor in COLUMNS:
            self.tree.heading(cid, text=heading, command=lambda c=cid: self._sort_by(c))
            self.tree.column(cid, width=width, anchor=anchor, stretch=cid in ("path", "findings"))
        for level, color in LEVEL_COLOR.items():
            self.tree.tag_configure(level, foreground=color)
        ysb = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        xsb = ttk.Scrollbar(table_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=ysb.set, xscrollcommand=xsb.set)
        ysb.pack(side="right", fill="y")
        xsb.pack(side="bottom", fill="x")
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        pane.add(table_frame, minsize=150, stretch="never")

        detail_frame = tk.Frame(pane, bg=PANEL)
        self.detail = tk.Text(detail_frame, bg=PANEL, fg=TEXT, relief="flat", wrap="word",
                              padx=14, pady=10, height=10, font=(self.font, 10), state="disabled",
                              insertbackground=TEXT, highlightthickness=0)
        dsb = ttk.Scrollbar(detail_frame, orient="vertical", command=self.detail.yview)
        self.detail.configure(yscrollcommand=dsb.set)
        dsb.pack(side="right", fill="y")
        self.detail.pack(fill="both", expand=True)
        mono = "DejaVu Sans Mono" if "DejaVu Sans Mono" in tkfont.families() else "TkFixedFont"
        self.detail.configure(tabs=("105",))
        self.detail.tag_configure("title", font=(self.font, 13, "bold"))
        self.detail.tag_configure("muted", foreground=MUTED)
        self.detail.tag_configure("key", foreground=MUTED)
        self.detail.tag_configure("mono", font=(mono, 10))
        self.detail.tag_configure("rule", font=(self.font, 10, "bold"))
        for level, color in LEVEL_COLOR.items():
            self.detail.tag_configure(level, foreground=color, font=(self.font, 10, "bold"))
        pane.add(detail_frame, minsize=140, stretch="always")
        self._write_details([("Select a file in the table to see its details.\n", "muted")])

    # --------------------------------------------------------- scan control
    def _browse(self):
        chosen = filedialog.askdirectory(initialdir=self.dir_var.get() or os.path.expanduser("~"),
                                         title="Choose the folder to scan")
        if chosen:
            self.dir_var.set(chosen)

    def start_scan(self):
        if self.scanning:
            return
        target = os.path.expanduser(self.dir_var.get().strip())
        if not target:
            messagebox.showwarning("No folder", "Please choose a folder first.")
            return
        # quick checks here so the message is friendly; backend.py checks again
        if not os.path.exists(target):
            messagebox.showerror("Invalid folder", f"This path does not exist:\n{target}")
            return
        if not os.path.isdir(target):
            messagebox.showerror("Invalid folder", f"This is a file, not a folder:\n{target}")
            return
        if not os.access(target, os.R_OK | os.X_OK):
            messagebox.showerror("Permission denied", f"You have no permission to read:\n{target}")
            return

        self.scanning, self.scan_started, self.scan_target = True, time.time(), target
        self.scan_btn.config(state="disabled")
        self.cancel_btn.config(state="normal")
        self.progress.config(mode="indeterminate")
        self.progress.start(12)
        self._set_status(f"Scanning {target} …", TEXT)
        include_pseudo = self.pseudo_var.get()
        threading.Thread(target=self._worker, args=(target, include_pseudo), daemon=True).start()

    def _worker(self, target, include_pseudo):
        """Runs in a thread: never touch tkinter widgets here, only the queue."""
        try:
            if not backend.backend_ready():
                self.messages.put(("status", "Building the C backend (make) …"))
                backend.build_backend()
            result = self.runner.run(target, include_pseudo)
            self.messages.put(("cancelled", None) if result is None else ("done", result))
        except backend.BackendError as exc:
            self.messages.put(("error", str(exc)))
        except Exception:                                   # a bug: show it, don't crash silently
            self.messages.put(("error", traceback.format_exc()))

    def cancel_scan(self):
        if self.scanning:
            self.runner.cancel()
            self._set_status("Cancelling …", MUTED)

    def _poll(self):
        """Runs in the window thread every 150 ms."""
        try:
            while True:
                kind, payload = self.messages.get_nowait()
                if kind == "status":
                    self._set_status(payload, TEXT)
                else:
                    self._finish_scan(kind, payload)
        except queue.Empty:
            pass
        if self.scanning and self.status.cget("text").startswith("Scanning"):
            self._set_status(f"Scanning {self.scan_target} … {time.time() - self.scan_started:.0f}s "
                             "(the C scanner reports no percentage, so the bar just animates)", TEXT)
        self.after(150, self._poll)

    def _finish_scan(self, kind, payload):
        self.scanning = False
        self.progress.stop()
        self.progress.config(mode="determinate", value=100 if kind == "done" else 0)
        self.scan_btn.config(state="normal")
        self.cancel_btn.config(state="disabled")
        if kind == "done":
            self._show_result(payload)
        elif kind == "cancelled":
            self._set_status("Scan cancelled.", LEVEL_COLOR["MEDIUM"])
        else:
            self._set_status("Scan failed.", LEVEL_COLOR["HIGH"])
            messagebox.showerror("Scan failed", payload)

    def _set_status(self, text, color):
        self.status.config(text=text, fg=color)

    # -------------------------------------------------------------- results
    def _show_result(self, result):
        backend.cleanup(self.result)          # delete the previous scan's temp files
        self.result = result
        total = result.entries_assessed or len(result.rows)
        self.cards[0].set(total)
        self.cards[1].set(result.count_level("HIGH"))
        self.cards[2].set(result.count_level("MEDIUM"))
        self.cards[3].set(result.count_level("LOW"))
        self.cards[4].set(result.total_findings)
        self.export_btn.config(state="normal")
        self.export_txt_btn.config(state="normal")

        note = f"Done: {total:,} entries scanned in {result.seconds:.1f}s."
        if result.unreadable:
            note += f"  {result.unreadable:,} path(s) could not be read."
        if result.skipped:
            note += f"  Skipped kernel views: {', '.join(result.skipped)}."
        self._set_status(note, LEVEL_COLOR["LOW"] if result.unreadable == 0 else LEVEL_COLOR["MEDIUM"])

        self._draw_charts(result)
        self._refresh_table()
        self._write_details([("Select a file in the table to see its details.\n", "muted")])

    def _draw_charts(self, result):
        fig = self.figure
        # Font sizes are in points, so on a screen whose DPI is higher than the 100 DPI
        # matplotlib expects, text grows and the three charts overlap. Scale it back.
        k = min(1.0, 100.0 / fig.dpi) if fig.dpi else 1.0
        with matplotlib.rc_context({"font.size": 10 * k}):
            self._draw_charts_scaled(result, k)

    def _draw_charts_scaled(self, result, k):
        fig = self.figure
        fig.clear()
        fig.set_layout_engine("constrained")
        axes = fig.subplots(1, 3, gridspec_kw={"width_ratios": [1, 1.5, 1.1]})

        def style(ax, title):
            ax.set_facecolor(PANEL)
            ax.set_title(title, color=TEXT, fontsize=11 * k, fontweight="bold", loc="left")
            ax.tick_params(colors=MUTED, labelsize=9 * k)
            for side in ("top", "right"):
                ax.spines[side].set_visible(False)
            for side in ("left", "bottom"):
                ax.spines[side].set_color(BORDER)

        titles = ("Risk distribution", "Security findings by rule", "Most common permissions")
        for ax, title in zip(axes, titles):
            style(ax, title)

        if result is None or not result.rows:
            for ax in axes:
                ax.set_xticks([]); ax.set_yticks([])
                msg = "Run a scan to see this chart" if result is None else "No data"
                ax.text(0.5, 0.5, msg, ha="center", va="center", color=MUTED, transform=ax.transAxes)
            self.canvas.draw_idle()
            return

        # 1) risk distribution
        counts = [result.count_level(lv) for lv in LEVEL_COLOR]
        labels = ["High", "Medium", "Low", "Clean"]
        bars = axes[0].bar(labels, counts, color=list(LEVEL_COLOR.values()))
        axes[0].bar_label(bars, color=TEXT, fontsize=9 * k, padding=2)
        axes[0].set_ylabel("files", color=MUTED)

        # 2) findings by rule (rule id + its title, taken from the CSV rows)
        hits, names = Counter(), {}
        for r in result.rows:
            for rid, title in zip(r.rule_ids, r.findings):
                hits[rid] += 1
                names.setdefault(rid, title)
        if hits:
            top = hits.most_common(11)[::-1]
            ylabels = [f"{rid}  {names[rid][:42]}" for rid, _ in top]
            bars = axes[1].barh(ylabels, [n for _, n in top], color="#b392f0")
            axes[1].bar_label(bars, color=TEXT, fontsize=9 * k, padding=2)
            axes[1].set_xlabel("files hit", color=MUTED)
        else:
            axes[1].set_xticks([]); axes[1].set_yticks([])
            axes[1].text(0.5, 0.5, "No security findings", ha="center", va="center",
                         color=LEVEL_COLOR["LOW"], transform=axes[1].transAxes)

        # 3) permission statistics (octal modes of everything scanned)
        modes = Counter(r.octal for r in result.rows).most_common(8)
        bars = axes[2].bar([m for m, _ in modes], [n for _, n in modes], color=ACCENT)
        axes[2].bar_label(bars, color=TEXT, fontsize=9 * k, padding=2)
        axes[2].set_xlabel("octal mode", color=MUTED)
        axes[2].set_ylabel("entries", color=MUTED)
        self.canvas.draw_idle()

    # ---- table ----
    def _rows_to_show(self):
        if not self.result:
            return []
        mode = self.filter_var.get()
        needle = self.search_var.get().strip().lower()
        rows = []
        for index, r in enumerate(self.result.rows):
            if mode == "With findings" and r.level == "NONE":
                continue
            if mode in LEVEL_COLOR and r.level != mode:
                continue
            if needle and needle not in (r.path + " " + r.owner + " " + r.group + " " +
                                         " ".join(r.findings) + " " + " ".join(r.rule_ids)).lower():
                continue
            rows.append((index, r))
        return rows

    def _sort_key(self, item):
        r = item[1]
        col = self.sort_col
        if col == "score":
            return (r.score, r.path)
        if col == "level":
            return (LEVEL_RANK[r.level], r.score)
        if col == "findings":
            return ", ".join(r.findings).lower()
        return str(getattr(r, col)).lower()

    def _sort_by(self, col):
        if self.sort_col == col:
            self.sort_reverse = not self.sort_reverse
        else:
            self.sort_col, self.sort_reverse = col, col in ("score", "level")
        self._refresh_table()

    def _refresh_table(self):
        self.tree.delete(*self.tree.get_children())
        rows = sorted(self._rows_to_show(), key=self._sort_key, reverse=self.sort_reverse)
        for index, r in rows[:MAX_TABLE_ROWS]:
            self.tree.insert("", "end", iid=str(index), tags=(r.level,), values=(
                r.name, r.path, r.type, r.owner, r.group, r.octal, r.symbolic,
                ", ".join(r.findings) or "-", r.score, r.level if r.level != "NONE" else "CLEAN"))
        for cid, heading, _w, _a in COLUMNS:           # show an arrow on the sorted column
            arrow = (" ▼" if self.sort_reverse else " ▲") if cid == self.sort_col else ""
            self.tree.heading(cid, text=heading + arrow)
        total = len(self.result.rows) if self.result else 0
        shown = min(len(rows), MAX_TABLE_ROWS)
        text = f"Showing {shown:,} of {len(rows):,} matching ({total:,} stored)"
        if len(rows) > MAX_TABLE_ROWS:
            text += f" - table limited to {MAX_TABLE_ROWS:,}; the exported CSV has all of them"
        self.count_label.config(text=text if self.result else "")

    # ---- details ----
    def _on_select(self, _event):
        selected = self.tree.selection()
        if selected and self.result:
            self._show_details(self.result.rows[int(selected[0])])

    def _write_details(self, parts):
        self.detail.config(state="normal")
        self.detail.delete("1.0", "end")
        for text, tag in parts:
            self.detail.insert("end", text, tag)
        self.detail.config(state="disabled")

    @staticmethod
    def _describe(triplet):
        names = [n for ch, n in zip(triplet, ("read", "write", "execute")) if ch != "-"]
        return ", ".join(names) if names else "no access"

    def _show_details(self, r):
        sym = r.symbolic.ljust(9)
        mode = int(r.octal, 8)
        special = [name for bit, name in ((0o4000, "SUID"), (0o2000, "SGID"), (0o1000, "Sticky bit"))
                   if mode & bit]
        shown_level = "CLEAN" if r.level == "NONE" else r.level
        p = [(f"{r.name}\n", "title"), (f"{r.path}\n\n", "mono")]

        def line(key, value, tag=None):
            p.append((f"{key}\t", "key"))
            p.append((f"{value}\n", tag or ""))

        line("Type", r.type)
        line("Owner", f"{r.owner} (uid {r.uid})")
        line("Group", f"{r.group} (gid {r.gid})")
        line("Size", f"{r.size:,} bytes")
        line("Permissions", f"{r.symbolic}  (octal {r.octal})", "mono")
        line("  owner", self._describe(sym[0:3]))
        line("  group", self._describe(sym[3:6]))
        line("  others", self._describe(sym[6:9]))
        line("Special bits", ", ".join(special) if special else "none")
        p.append(("Risk\t", "key"))
        p.append((f"{shown_level}  (score {r.score}/100)\n\n", r.level))

        found, breakdown = self.result.details.get(r.path, ([], ""))
        if found:
            p.append(("Security findings\n", "title"))
            for f in found:
                p.append((f"{f.rule_id}  {f.title}\n", "rule"))
                if f.why:
                    p.append(("   Why: ", "key")); p.append((f"{f.why}\n", ""))
                if f.fix:
                    p.append(("   Fix: ", "key")); p.append((f"{f.fix}\n", "mono"))
            if breakdown:
                p.append(("\nScore breakdown   ", "key")); p.append((f"{breakdown}\n", "mono"))
        elif r.findings:                                    # report not available: use the CSV
            p.append(("Security findings\n", "title"))
            for rid, title in zip(r.rule_ids, r.findings):
                p.append((f"{rid}  {title}\n", "rule"))
            p.append((f"Recommendation: {r.recommendations}\n", ""))
        else:
            p.append(("No security findings for this entry.\n", "muted"))
        self._write_details(p)

    # --------------------------------------------------------------- export
    def export(self, kind):
        if not self.result:
            return
        csv_kind = kind == "csv"
        path = filedialog.asksaveasfilename(
            title="Export report", defaultextension=".csv" if csv_kind else ".txt",
            initialfile="permission_report.csv" if csv_kind else "permission_report.txt",
            filetypes=[("CSV file", "*.csv")] if csv_kind else [("Text report", "*.txt")])
        if not path:
            return
        try:
            backend.export_file(self.result, "csv" if csv_kind else "txt", path)
        except backend.BackendError as exc:
            messagebox.showerror("Export failed", str(exc))
            return
        messagebox.showinfo("Export complete", f"Report saved to:\n{path}")

    def _on_close(self):
        self.runner.cancel()
        backend.cleanup(self.result)
        self.destroy()


def main():
    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()
