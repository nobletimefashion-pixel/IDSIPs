#!/usr/bin/env python3
"""SentinelNet bootstrapper: cyber-styled splash + setup wizard.

Runs BEFORE the main dashboard UI:
  1. preflight   - python, directories, virtualenv
  2. config      - validate config.yaml
  3. dependencies- verify (and optionally pip-install) requirements
  4. assets      - download / checksum / extract configured archives
  5. sensors     - detect (and optionally install) tshark + Suricata, fetch
                   ET Open rules, patch suricata-local.yaml, check interface
  6. database    - open sqlite, ensure schema
  7. model       - verify model metadata + weights
  8. launch      - spawn run.py, wait for /api/health, open the browser

Usage:
  python bootstrap.py                  splash, setup, launch dashboard
  python bootstrap.py --setup-only     setup but do not launch the app
  python bootstrap.py --console        plain-text mode (no tkinter needed)
  python bootstrap.py --no-auto-start  wait for the START button
  python bootstrap.py --no-browser     do not open the web browser
  python bootstrap.py --no-install-deps   never run pip; fail if packages missing
  python bootstrap.py --no-install-tools  never download/install tshark, Suricata
                                          or rules (detect-only sensors phase)
  python bootstrap.py -- --demo        args after -- are passed to run.py
"""
from __future__ import annotations

import argparse
import logging
import queue
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

if getattr(sys, "frozen", False):
    BASE = Path(sys.executable).resolve().parent
else:
    BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))

from backend.bootstrap import PHASES, run_setup  # noqa: E402

# --------------------------------------------------------------------- style
BG        = "#04070a"
PANEL     = "#070d11"
PANEL_2   = "#0a1418"
EDGE      = "#12262d"
NEON      = "#00ff9c"
CYAN      = "#00e5ff"
AMBER     = "#ffb020"
RED       = "#ff4d5e"
DIM       = "#2f5a50"
TEXT      = "#9df0c8"
MUTED     = "#5d8f82"
MONO      = "Consolas"

SPINNER = "|/-\\"

GLYPHS = "0123456789ABCDEF#$%&*+=<>/\\{}[]|~^"


# ----------------------------------------------------------------- utilities
def lerp_color(c1: str, c2: str, t: float) -> str:
    a = [int(c1[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(c2[i:i + 2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{int(x + (y - x) * t):02x}" for x, y in zip(a, b))


def bar_text(frac: float, width: int = 40) -> str:
    n = int(max(0.0, min(1.0, frac)) * width)
    return "[" + "#" * n + "-" * (width - n) + f"] {frac * 100:5.1f}%"


def tail_file(path: Path, lines: int = 6) -> list[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:]
    except OSError:
        return []


# ============================================================== console mode
class ConsoleUI:
    """Text fallback: same events, terminal rendering (also used by --console)."""

    def __init__(self) -> None:
        self._last_pct = -1

    def emit(self, ev: dict) -> None:
        kind = ev.get("type")
        if kind == "progress":
            pct = int(ev["overall"] * 100)
            if pct != self._last_pct:
                self._last_pct = pct
                msg = ev.get("message") or ev.get("phase", "")
                eta = ev.get("eta")
                eta_txt = f"  ~{eta:.0f}s left" if eta else ""
                print(f"\r{bar_text(ev['overall'])} {msg:<30.30}{eta_txt}",
                      end="", flush=True)
        elif kind == "phase":
            st, title, detail = ev["status"], ev["phase"], ev.get("detail", "")
            marks = {"start": "[ .. ]", "ok": "[ OK ]", "fail": "[FAIL]",
                     "warn": "[WARN]", "skipped": "[SKIP ]"}
            if st != "start":
                self._line(f"{marks.get(st, '[    ]')} {title:<24.24} {detail}")
        elif kind == "log":
            tag = {"warn": "WARN ", "error": "ERROR", "ok": "OK   "}.get(
                ev.get("level", "info"), "INFO ")
            self._line(f"       {tag} {ev['msg']}")
        elif kind == "done":
            verdict = "SETUP COMPLETE" if ev["ok"] else (
                "SETUP CANCELLED" if ev.get("cancelled") else "SETUP FAILED")
            print(f"\r{verdict} in {ev.get('elapsed', 0):.1f}s{' ' * 20}")

    @staticmethod
    def _line(text: str) -> None:
        """Print a full line, erasing any in-place progress bar underneath."""
        pad = max(0, 84 - len(text))
        print(f"\r{text}{' ' * pad}")

    def finish(self, ok: bool) -> None:
        print("ready." if ok else "setup did not complete.")


# =============================================================== splash (tk)
class SplashApp:
    SEGMENTS = 44          # cells in the segmented progress bar
    RAIN_TICK_MS = 100
    POLL_MS = 50

    def __init__(self, args: argparse.Namespace, run_args: list[str]) -> None:
        import tkinter as tk

        self.tk = tk
        self.args = args
        self.run_args = run_args
        self.q: queue.Queue[dict] = queue.Queue()
        self.cancel = threading.Event()
        self.worker: threading.Thread | None = None
        self.child: subprocess.Popen | None = None

        self.frac = 0.0
        self.scan = 0
        self.spin = 0
        self.elapsed0 = time.time()
        self.phase_status: dict[str, tuple[str, str]] = {}
        self.phase_labels: dict[str, dict] = {}
        self.state = "idle"          # idle | running | failed | ready
        self.started = False

        self.root = tk.Tk()
        self.root.title("SentinelNet // Secure Bootstrap")
        self.root.configure(bg=BG)
        self.root.resizable(False, False)
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

        w, h = 980, 640
        x = (self.root.winfo_screenwidth() - w) // 2
        y = (self.root.winfo_screenheight() - h) // 2
        self.root.geometry(f"{w}x{h}+{x}+{y}")

        self._build_rain(w, h)
        self._build_header()
        self._build_progress()
        self._build_body()
        self._build_footer()

        self.root.bind("<Escape>", lambda _e: self.on_close())
        self.root.bind("<Control-r>", lambda _e: self.retry())

        if args.auto_start and args.console is False:
            self.root.after(350, self.start)

    # ------------------------------------------------------------- matrix rain
    def _build_rain(self, w: int, h: int) -> None:
        self.rain = self.tk.Canvas(self.root, width=w, height=h,
                                   bg=BG, highlightthickness=0)
        self.rain.place(x=0, y=0)
        self._rain_cols: list[dict] = []
        col_w, rows = 16, h // 14 + 2
        for i in range(w // col_w + 1):
            x = i * col_w + 4
            head = -self._rnd(rows)
            chars = [self._rnd_char() for _ in range(14)]
            tail = self.rain.create_text(
                x, head * 14, text="\n".join(chars), anchor="n",
                font=(MONO, 9), fill="#07251b")
            head_id = self.rain.create_text(
                x, head * 14, text=self._rnd_char(), anchor="n",
                font=(MONO, 9, "bold"), fill="#0d6b4a")
            self._rain_cols.append({
                "x": x, "head": head, "rows": rows, "speed": 1 + (i % 3),
                "tail": tail, "head_id": head_id, "chars": chars,
                "tick": i % 5,
            })
        self._rain_tick()

    @staticmethod
    def _rnd(n: int) -> int:
        import random
        return random.randint(0, n)

    @staticmethod
    def _rnd_char() -> str:
        import random
        return random.choice(GLYPHS)

    def _rain_tick(self) -> None:
        if not self.root.winfo_exists():
            return
        for col in self._rain_cols:
            col["head"] += col["speed"]
            if col["head"] > col["rows"] + 16:
                col["head"] = -self._rnd(14)
                col["chars"] = [self._rnd_char() for _ in range(14)]
            y = col["head"] * 14
            self.rain.coords(col["head_id"], col["x"], y)
            self.rain.itemconfigure(col["head_id"], text=self._rnd_char())
            col["tick"] += 1
            if col["tick"] >= 5:
                col["tick"] = 0
                col["chars"][self._rnd(13)] = self._rnd_char()
                self.rain.coords(col["tail"], col["x"], y)
                self.rain.itemconfigure(col["tail"], text="\n".join(col["chars"]))
        self.root.after(self.RAIN_TICK_MS, self._rain_tick)

    # ---------------------------------------------------------------- widgets
    def _panel(self, parent, **kw):
        return self.tk.Frame(parent, bg=PANEL, highlightthickness=1,
                             highlightbackground=EDGE, **kw)

    def _build_header(self) -> None:
        pad = self.tk.Frame(self.root, bg=BG)
        pad.place(x=12, y=12, width=956, height=58)
        hdr = self._panel(pad)
        hdr.pack(fill="both", expand=True)

        badge = self.tk.Label(hdr, text=" \u25c8 ", font=(MONO, 16, "bold"),
                              bg=PANEL, fg=CYAN)
        badge.pack(side="left", padx=(14, 6))

        left = self.tk.Frame(hdr, bg=PANEL)
        left.pack(side="left", fill="y", pady=8)
        self.title_lbl = self.tk.Label(
            left, text="SENTINELNET", font=(MONO, 17, "bold"),
            bg=PANEL, fg=NEON, anchor="w")
        self.title_lbl.pack(anchor="w")
        self.subtitle_lbl = self.tk.Label(
            left, text="SECURE BOOTSTRAP // AI-NIDS & SOAR",
            font=(MONO, 9), bg=PANEL, fg=MUTED, anchor="w")
        self.subtitle_lbl.pack(anchor="w")

        right = self.tk.Frame(hdr, bg=PANEL)
        right.pack(side="right", padx=16)
        self.secure_lbl = self.tk.Label(
            right, text="\u25cf CHANNEL SECURE", font=(MONO, 9, "bold"),
            bg=PANEL, fg=NEON)
        self.secure_lbl.pack(anchor="e")
        self.mode_lbl = self.tk.Label(
            right, text="MODE: SETUP WIZARD", font=(MONO, 9),
            bg=PANEL, fg=MUTED)
        self.mode_lbl.pack(anchor="e")
        self._glitch()

    def _glitch(self) -> None:
        """Briefly tint the title like a corrupted frame."""
        import random
        if self.root.winfo_exists():
            self.title_lbl.configure(fg=random.choice((NEON, NEON, CYAN, "#7dffce")))
            self.root.after(random.randint(60, 140),
                            lambda: self.title_lbl.configure(fg=NEON))
            self.root.after(random.randint(2200, 4200), self._glitch)

    def _build_progress(self) -> None:
        pad = self.tk.Frame(self.root, bg=BG)
        pad.place(x=12, y=78, width=956, height=96)
        box = self._panel(pad)
        box.pack(fill="both", expand=True)

        top = self.tk.Frame(box, bg=PANEL)
        top.pack(fill="x", padx=16, pady=(12, 4))
        self.phase_title = self.tk.Label(
            top, text="AWAITING START", font=(MONO, 11, "bold"),
            bg=PANEL, fg=CYAN, anchor="w")
        self.phase_title.pack(side="left")
        self.pct_lbl = self.tk.Label(
            top, text="0.0%", font=(MONO, 20, "bold"), bg=PANEL, fg=NEON)
        self.pct_lbl.pack(side="right")
        self.hex_lbl = self.tk.Label(
            top, text="0x00", font=(MONO, 9), bg=PANEL, fg=MUTED)
        self.hex_lbl.pack(side="right", padx=(0, 12))

        self.bar = self.tk.Canvas(box, height=34, bg=PANEL_2,
                                  highlightthickness=1, highlightbackground=EDGE)
        self.bar.pack(fill="x", padx=16, pady=(2, 4))
        self.bar.bind("<Configure>", lambda _e: self.draw_bar())

        bottom = self.tk.Frame(box, bg=PANEL)
        bottom.pack(fill="x", padx=16, pady=(0, 10))
        self.msg_lbl = self.tk.Label(
            bottom, text="preparing secure session...", font=(MONO, 9),
            bg=PANEL, fg=MUTED, anchor="w")
        self.msg_lbl.pack(side="left", fill="x", expand=True)
        self.elapsed_lbl = self.tk.Label(
            bottom, text="00:00", font=(MONO, 9), bg=PANEL, fg=MUTED)
        self.elapsed_lbl.pack(side="right")

    def draw_bar(self) -> None:
        cv = self.bar
        cv.delete("all")
        w = max(cv.winfo_width(), 40)
        h = 34
        n = self.SEGMENTS
        gap = 3
        cw = (w - 10 - gap * (n - 1)) / n
        filled = self.frac * n
        for i in range(n):
            x0 = 5 + i * (cw + gap)
            x1 = x0 + cw
            if i + 1 <= filled:
                col = lerp_color(NEON, CYAN, i / max(1, n - 1))
            elif i < filled:
                part = filled - i
                cv.create_rectangle(x0 + 1, 6, x1 - 1, h - 6,
                                    outline="", fill=lerp_color(NEON, CYAN, i / max(1, n - 1)))
                cv.create_rectangle(x0 + cw * part, 6, x1 - 1, h - 6,
                                    outline="", fill="#0c1a1f")
                continue
            else:
                col = "#0c1a1f"
            cv.create_rectangle(x0 + 1, 6, x1 - 1, h - 6, outline="", fill=col)
        # sweeping scan highlight over the filled region
        if self.frac > 0:
            sx = 5 + (self.scan % max(1, int(filled))) * (cw + gap)
            cv.create_rectangle(sx, 4, sx + cw * 2 + gap, h - 4,
                                outline="", fill="#d8fff0", stipple="gray50")
        # cyber corner brackets
        for cx, dx in ((2, 1), (w - 2, -1)):
            cv.create_line(cx, 2, cx, 12, fill=CYAN)
            cv.create_line(cx, 2, cx + 10 * dx, 2, fill=CYAN)
            cv.create_line(cx, h - 2, cx, h - 12, fill=CYAN)
            cv.create_line(cx, h - 2, cx + 10 * dx, h - 2, fill=CYAN)

    def _build_body(self) -> None:
        body = self.tk.Frame(self.root, bg=BG)
        body.place(x=12, y=182, width=956, height=386)

        # ---- phase checklist (left)
        left = self._panel(body)
        left.pack(side="left", fill="both", padx=(0, 6), expand=True)
        hd = self.tk.Label(left, text=" EXECUTION SEQUENCE ", font=(MONO, 10, "bold"),
                           bg=PANEL_2, fg=CYAN, anchor="w", padx=10)
        hd.pack(fill="x", padx=8, pady=(8, 6))
        for i, ph in enumerate(PHASES, start=1):
            row = self.tk.Frame(left, bg=PANEL)
            row.pack(fill="x", padx=12, pady=2)
            mark = self.tk.Label(row, text="[  ]", width=5, anchor="w",
                                 font=(MONO, 10, "bold"), bg=PANEL, fg=DIM)
            mark.pack(side="left")
            name = self.tk.Label(row, text=f"{i}. {ph.title}", width=30, anchor="w",
                                 font=(MONO, 10), bg=PANEL, fg=TEXT)
            name.pack(side="left", padx=(4, 0))
            detail = self.tk.Label(row, text="", anchor="e", font=(MONO, 9),
                                   bg=PANEL, fg=MUTED)
            detail.pack(side="right", fill="x", expand=True)
            self.phase_labels[ph.key] = {"mark": mark, "name": name, "detail": detail}
        # launch pseudo-phase
        row = self.tk.Frame(left, bg=PANEL)
        row.pack(fill="x", padx=12, pady=2)
        self._launch_row = {
            "mark": self.tk.Label(row, text="[  ]", width=5, anchor="w",
                                  font=(MONO, 10, "bold"), bg=PANEL, fg=DIM),
            "name": self.tk.Label(row, text=f"{len(PHASES) + 1}. Launch SentinelNet",
                                  width=30, anchor="w", font=(MONO, 10),
                                  bg=PANEL, fg=TEXT),
            "detail": self.tk.Label(row, text="", anchor="e", font=(MONO, 9),
                                    bg=PANEL, fg=MUTED),
        }
        self._launch_row["mark"].pack(side="left")
        self._launch_row["name"].pack(side="left", padx=(4, 0))
        self._launch_row["detail"].pack(side="right", fill="x", expand=True)
        self.phase_labels["launch"] = self._launch_row

        note = self.tk.Label(
            left,
            text="abort with ESC · retry with CTRL+R\n"
                 "dry-run isolation stays armed until you change Settings",
            font=(MONO, 8), bg=PANEL, fg=DIM, justify="left", anchor="w")
        note.pack(side="bottom", fill="x", padx=12, pady=(4, 8))

        # ---- terminal log (right)
        right = self._panel(body)
        right.pack(side="left", fill="both", padx=(6, 0), expand=True)
        hd2 = self.tk.Label(right, text=" SYSLOG ", font=(MONO, 10, "bold"),
                            bg=PANEL_2, fg=NEON, anchor="w", padx=10)
        hd2.pack(fill="x", padx=8, pady=(8, 6))
        self.log = self.tk.Text(right, bg="#03080a", fg=TEXT, font=(MONO, 9),
                                relief="flat", highlightthickness=1,
                                highlightbackground=EDGE, wrap="word",
                                state="disabled", insertbackground=NEON)
        self.log.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        for tag, color in (("info", TEXT), ("ok", NEON), ("warn", AMBER),
                           ("err", RED), ("sys", CYAN)):
            self.log.tag_configure(tag, foreground=color)

    def _build_footer(self) -> None:
        pad = self.tk.Frame(self.root, bg=BG)
        pad.place(x=12, y=576, width=956, height=52)
        foot = self._panel(pad)
        foot.pack(fill="both", expand=True)

        self.state_lbl = self.tk.Label(
            foot, text="\u25cf IDLE", font=(MONO, 10, "bold"),
            bg=PANEL, fg=MUTED, padx=12)
        self.state_lbl.pack(side="left", pady=12)
        self.spin_lbl = self.tk.Label(foot, text="|", font=(MONO, 11, "bold"),
                                      bg=PANEL, fg=NEON)
        self.spin_lbl.pack(side="left")

        btn_kw = dict(font=(MONO, 10, "bold"), bd=0, padx=16, pady=6,
                      relief="flat", cursor="hand2")
        self.primary_btn = self.tk.Button(
            foot, text="START SETUP", bg="#0e2a20", fg=NEON,
            activebackground=NEON, activeforeground=BG,
            command=self.on_primary, **btn_kw)
        self.primary_btn.pack(side="right", padx=(8, 12), pady=8)
        exit_btn = self.tk.Button(
            foot, text="EXIT", bg="#1a1013", fg=RED,
            activebackground=RED, activeforeground=BG,
            command=self.on_close, **btn_kw)
        exit_btn.pack(side="right", pady=8)

        self.root.after(self.POLL_MS, self.poll)
        self.root.after(1000, self.tick_clock)

    # ------------------------------------------------------------- behaviour
    def log_line(self, msg: str, tag: str = "info") -> None:
        self.log.configure(state="normal")
        self.log.insert("end", f"> {msg}\n", tag)
        self.log.see("end")
        self.log.configure(state="disabled")

    def set_state(self, state: str, text: str, color: str) -> None:
        self.state = state
        self.state_lbl.configure(text=text, fg=color)

    def on_primary(self) -> None:
        if self.state == "idle":
            self.start()
        elif self.state == "running":
            self.cancel.set()
            self.log_line("abort requested...", "warn")
            self.msg_lbl.configure(text="aborting...")
        elif self.state == "failed":
            self.retry()
        elif self.state == "ready":
            self.open_dashboard()

    def start(self) -> None:
        if self.started:
            return
        self.started = True
        self.cancel.clear()
        self.elapsed0 = time.time()
        self.phase_status.clear()
        for labels in self.phase_labels.values():
            labels["mark"].configure(text="[  ]", fg=DIM)
            labels["detail"].configure(text="")
            labels["name"].configure(fg=TEXT)
        self.set_state("running", "\u25cf EXECUTING", CYAN)
        self.primary_btn.configure(text="ABORT", bg="#1a1013", fg=RED,
                                   activebackground=RED, activeforeground=BG)
        self.phase_title.configure(text="EXECUTING SETUP SEQUENCE")
        self.log_line("bootstrap session started", "sys")
        self.worker = threading.Thread(target=self._run, name="setup", daemon=True)
        self.worker.start()

    def retry(self) -> None:
        if self.worker is not None and self.worker.is_alive():
            return
        self.frac = 0.0
        self.started = False
        self.log_line("--- retry ---", "sys")
        self.start()

    def on_close(self) -> None:
        self.cancel.set()
        # The dashboard child (if healthy) keeps running on purpose: closing
        # the splash must not take the application down.
        self.root.destroy()

    def _run(self) -> None:
        cfg = Path(self.args.config)
        report = run_setup(cfg, emit=self.q.put, cancel=self.cancel,
                           auto_install_deps=self.args.install_deps,
                           auto_install_tools=self.args.install_tools,
                           base=BASE, overall_cap=0.95,
                           force=getattr(self.args, "force", False))
        if report.ok and not self.args.setup_only and not self.cancel.is_set():
            self._launch(cfg)
        else:
            self.q.put({"type": "finished", "ok": report.ok,
                        "cancelled": report.cancelled})

    # ---------------------------------------------------------------- launch
    def _launch(self, cfg: Path) -> None:
        from backend.settings import Settings

        def emit(ev: dict) -> None:
            self.q.put(ev)

        emit({"type": "phase", "phase": "launch", "status": "start"})
        emit({"type": "progress", "overall": 0.95, "phase": "launch",
              "frac": 0.0, "message": "starting application"})
        try:
            settings = Settings.load(cfg)
        except Exception as e:  # pragma: no cover - config phase already passed
            emit({"type": "phase", "phase": "launch", "status": "fail",
                  "detail": str(e)})
            emit({"type": "finished", "ok": False, "cancelled": False})
            return

        out = open(BASE / "data" / "app_stdout.txt", "ab")
        err = open(BASE / "data" / "app_stderr.txt", "ab")
        # --no-browser suppresses every auto-opened UI, native window included
        run_args = list(self.run_args)
        if (self.args.no_browser and "--native" not in run_args
                and "--browser" not in run_args):
            run_args.append("--browser")
        native_ui = bool(settings.ui.native_window)
        if "--native" in run_args:
            native_ui = True
        if "--browser" in run_args:
            native_ui = False
        if getattr(sys, "frozen", False):
            cmd = [sys.executable, "--serve", "--config", str(cfg),
                   *run_args]
        else:
            cmd = [sys.executable, str(BASE / "run.py"), "--config", str(cfg),
                   *run_args]
        emit({"type": "log", "msg": "spawning: " + " ".join(cmd), "level": "info"})
        try:
            kwargs: dict = {"stdout": out, "stderr": err, "cwd": str(BASE)}
            if sys.platform == "win32":
                kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
            self.child = subprocess.Popen(cmd, **kwargs)
        except OSError as e:
            out.close(); err.close()
            emit({"type": "phase", "phase": "launch", "status": "fail",
                  "detail": str(e)})
            emit({"type": "finished", "ok": False, "cancelled": False})
            return
        finally:
            out.close(); err.close()

        host = settings.server.host
        if host in ("0.0.0.0", "::"):
            host = "127.0.0.1"
        url = f"http://{host}:{settings.server.port}"
        health = f"{url}/api/health"
        timeout = 60.0
        t0 = time.time()
        while time.time() - t0 < timeout:
            if self.cancel.is_set():
                emit({"type": "phase", "phase": "launch", "status": "skipped",
                      "detail": "aborted"})
                emit({"type": "finished", "ok": False, "cancelled": True})
                return
            if self.child.poll() is not None:
                rc = self.child.returncode
                detail = f"run.py exited with code {rc}"
                emit({"type": "log", "msg": detail, "level": "error"})
                for line in tail_file(BASE / "data" / "app_stderr.txt"):
                    emit({"type": "log", "msg": line, "level": "err"})
                emit({"type": "phase", "phase": "launch", "status": "fail",
                      "detail": detail})
                emit({"type": "finished", "ok": False, "cancelled": False})
                return
            frac = (time.time() - t0) / timeout
            emit({"type": "progress", "overall": 0.95 + 0.05 * min(1.0, frac),
                  "phase": "launch", "frac": min(1.0, frac),
                  "message": "waiting for /api/health"})
            try:
                with urllib.request.urlopen(health, timeout=1.5) as resp:
                    if resp.status == 200:
                        emit({"type": "progress", "overall": 1.0,
                              "phase": "launch", "frac": 1.0,
                              "message": "health check ok"})
                        emit({"type": "phase", "phase": "launch", "status": "ok",
                              "detail": url})
                        emit({"type": "log",
                              "msg": f"dashboard healthy at {url}", "level": "ok"})
                        if native_ui:
                            emit({"type": "log",
                                  "msg": "native window mode - "
                                         "dashboard opens in its own window",
                                  "level": "ok"})
                        elif not self.args.no_browser:
                            webbrowser.open(url)
                        emit({"type": "finished", "ok": True, "cancelled": False,
                              "url": url})
                        return
            except Exception:
                pass
            time.sleep(0.5)
        emit({"type": "phase", "phase": "launch", "status": "fail",
              "detail": f"no health response within {int(timeout)}s"})
        emit({"type": "log", "msg": "server did not answer /api/health - "
                                    "check data/app_stderr.txt", "level": "err"})
        emit({"type": "finished", "ok": False, "cancelled": False})

    # -------------------------------------------------------------- UI events
    def poll(self) -> None:
        try:
            while True:
                self._handle(self.q.get_nowait())
        except queue.Empty:
            pass
        if self.root.winfo_exists():
            self.root.after(self.POLL_MS, self.poll)

    def _handle(self, ev: dict) -> None:
        kind = ev.get("type")
        if kind == "progress":
            self.frac = ev["overall"]
            self.pct_lbl.configure(text=f"{self.frac * 100:.1f}%")
            self.hex_lbl.configure(text=f"0x{int(self.frac * 255):02X}")
            if ev.get("message"):
                self.msg_lbl.configure(text=ev["message"])
            self.draw_bar()
        elif kind == "phase":
            key, st = ev["phase"], ev["status"]
            labels = self.phase_labels.get(key)
            if labels is None:
                return
            if key not in self.phase_status or st != "start":
                self.phase_status[key] = (st, ev.get("detail", ""))
            marks = {"start": ("[ .. ]", CYAN), "ok": ("[ OK ]", NEON),
                     "warn": ("[WARN]", AMBER), "fail": ("[FAIL]", RED),
                     "skipped": ("[SKIP]", AMBER)}
            if st in marks:
                text, color = marks[st]
                labels["mark"].configure(text=text, fg=color)
            detail = ev.get("detail", "")
            if detail and st != "start":
                labels["detail"].configure(text=detail[:44])
                tags = {"ok": "ok", "fail": "err", "warn": "warn", "skipped": "warn"}
                self.log_line(f"{key}: {detail}", tags.get(st, "info"))
            if st == "start":
                self.phase_title.configure(text=f"PHASE: {key.upper()}")
                labels["name"].configure(fg=CYAN)
            elif st != "skipped":
                labels["name"].configure(fg=RED if st == "fail" else TEXT)
                if st == "fail":
                    self.set_state("failed", "● FAILED", RED)
                    self.phase_title.configure(text="SEQUENCE HALTED")
        elif kind == "log":
            tags = {"warn": "warn", "error": "err", "ok": "ok"}
            self.log_line(ev["msg"], tags.get(ev.get("level"), "info"))
        elif kind == "finished":
            self._finished(ev)

    def _finished(self, ev: dict) -> None:
        if ev.get("cancelled"):
            self.set_state("failed", "\u25cf ABORTED", AMBER)
            self.msg_lbl.configure(text="setup aborted by operator")
            self.log_line("setup aborted", "warn")
        elif ev.get("ok"):
            self.frac = 1.0
            self.draw_bar()
            self.pct_lbl.configure(text="100.0%")
            self.hex_lbl.configure(text="0xFF")
            if self.args.setup_only:
                self.set_state("ready", "\u25cf READY", NEON)
                self.msg_lbl.configure(text="setup complete - application not started")
                self.phase_title.configure(text="SETUP COMPLETE")
            else:
                self.set_state("ready", "\u25cf ONLINE", NEON)
                self.msg_lbl.configure(text=f"dashboard live at {ev.get('url', '')}")
                self.phase_title.configure(text="ALL SYSTEMS NOMINAL")
            self.log_line("setup sequence complete", "ok")
            self.primary_btn.configure(
                text="OPEN DASHBOARD" if not self.args.setup_only else "DONE",
                bg="#0e2a20", fg=NEON, activebackground=NEON, activeforeground=BG)
        else:
            self.set_state("failed", "\u25cf FAILED", RED)
            self.msg_lbl.configure(text="setup failed - see syslog for details")
            self.primary_btn.configure(text="RETRY", bg="#1a1013", fg=AMBER,
                                       activebackground=AMBER, activeforeground=BG)
        self.spin_lbl.configure(text=" ")

    def open_dashboard(self) -> None:
        from backend.settings import Settings
        try:
            s = Settings.load(Path(self.args.config))
            host = s.server.host
            if host in ("0.0.0.0", "::"):
                host = "127.0.0.1"
            webbrowser.open(f"http://{host}:{s.server.port}")
        except Exception as e:
            self.log_line(f"cannot open browser: {e}", "warn")

    # ------------------------------------------------------------------ clock
    def tick_clock(self) -> None:
        if not self.root.winfo_exists():
            return
        if self.state == "running":
            self.spin_lbl.configure(text=SPINNER[self.spin % len(SPINNER)])
            self.spin += 1
        secs = int(time.time() - self.elapsed0)
        self.elapsed_lbl.configure(text=f"{secs // 60:02d}:{secs % 60:02d}")
        if self.state == "running":
            self.scan += 1
            self.draw_bar()
        self.root.after(250, self.tick_clock)

    def run(self) -> int:
        self.root.mainloop()
        return 0 if self.state == "ready" else (1 if self.state == "failed" else 0)


# ======================================================================== main
def main() -> int:
    # frozen build: the parent re-spawns the same exe with --serve to run
    # the dashboard in-process (there is no run.py on disk to spawn)
    if "--serve" in sys.argv:
        sys.argv = [a for a in sys.argv if a != "--serve"]
        import run as _run
        return _run.main()

    if getattr(sys, "frozen", False) and "-m" in sys.argv:
        # A frozen SentinelNet.exe is not a python interpreter. Older builds
        # spawned `SentinelNet.exe -m pip install ...` from the dependency
        # phase; without this guard that relaunches this very splash forever.
        stray = sys.argv[sys.argv.index("-m"):]
        print(f"ignoring stray interpreter args from a self-spawn: "
              f"{' '.join(stray)}", file=sys.stderr)
        sys.argv = sys.argv[:sys.argv.index("-m")]

    parser = argparse.ArgumentParser(description="SentinelNet bootstrapper")
    parser.add_argument("--config", default=str(BASE / "config.yaml"))
    parser.add_argument("--setup-only", action="store_true",
                        help="run setup but do not launch run.py")
    parser.add_argument("--console", action="store_true",
                        help="text mode instead of the splash window")
    parser.add_argument("--no-auto-start", dest="auto_start", action="store_false",
                        default=True, help="wait for the START button")
    parser.add_argument("--no-browser", action="store_true",
                        help="do not open the browser after launch")
    parser.add_argument("--no-install-deps", dest="install_deps",
                        action="store_false", default=None,
                        help="never run pip; fail if packages are missing")
    parser.add_argument("--no-install-tools", dest="install_tools",
                        action="store_false", default=None,
                        help="never download/install tshark, Suricata or rules")
    parser.add_argument("--force", action="store_true",
                        help="ignore a valid cached setup and re-run every phase")
    parser.add_argument("--quick", action="store_true",
                        help="use the cached setup when inputs are unchanged "
                             "(default behaviour; kept for explicitness)")
    parser.add_argument("--skip-checks", action="store_true",
                        help="skip the preflight probes (native imports, "
                             "capture permissions)")
    parser.add_argument("--json", action="store_true",
                        help="emit the setup report as JSON and exit")
    parser.add_argument("-v", "--verbose", action="store_true")
    args, run_args = parser.parse_known_args()
    # everything after an explicit "--" belongs to run.py
    if "--" in sys.argv:
        run_args = sys.argv[sys.argv.index("--") + 1:]

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
    )

    # dependency/tool auto-install defaults come from config unless overridden
    if args.install_deps is None or args.install_tools is None:
        try:
            from backend.settings import Settings
            boot = Settings.load(args.config).bootstrap
            if args.install_deps is None:
                args.install_deps = boot.auto_install_deps
            if args.install_tools is None:
                args.install_tools = boot.auto_install_tools
        except Exception:
            pass
    if args.install_deps is None:
        args.install_deps = True
    if args.install_tools is None:
        args.install_tools = True

    if args.json:
        import json as _json
        report = run_setup(args.config, emit=lambda ev: None,
                           auto_install_deps=args.install_deps,
                           auto_install_tools=args.install_tools,
                           force=args.force, skip_checks=args.skip_checks)
        print(_json.dumps({
            "ok": report.ok, "cancelled": report.cancelled,
            "elapsed": round(report.elapsed, 2),
            "results": {k: {"status": v[0], "detail": v[1]}
                        for k, v in report.results.items()},
        }, indent=2))
        return 0 if report.ok else 1

    from backend import discovery
    headless = discovery.is_headless()

    try:
        import tkinter  # noqa: F401
        gui_ok = not headless
    except ImportError:
        gui_ok = False

    if args.console or not gui_ok:
        if headless and not args.console:
            print("headless environment - using console mode", file=sys.stderr)
        elif not gui_ok and not args.console:
            print("tkinter unavailable - falling back to console mode",
                  file=sys.stderr)
        args.auto_start = True
        ui = ConsoleUI()
        report = run_setup(args.config, emit=ui.emit,
                           auto_install_deps=args.install_deps,
                           auto_install_tools=args.install_tools,
                           force=args.force, skip_checks=args.skip_checks)
        ok = report.ok
        if ok and not args.setup_only:
            print("\nlaunching application...")
            if args.no_browser and "--native" not in run_args \
                    and "--browser" not in run_args:
                run_args = [*run_args, "--browser"]
            if getattr(sys, "frozen", False):
                spawn = [sys.executable, "--serve", "--config", args.config,
                         *run_args]
            else:
                spawn = [sys.executable, str(BASE / "run.py"), "--config",
                         args.config, *run_args]
            app = subprocess.Popen(spawn, cwd=str(BASE))
            import urllib.request as _ur
            import time as _t
            from backend.settings import Settings as _S
            try:
                s = _S.load(args.config)
                host = s.server.host if s.server.host not in ("0.0.0.0", "::") else "127.0.0.1"
                url = f"http://{host}:{s.server.port}/api/health"
                healthy = False
                for _ in range(120):
                    try:
                        _ur.urlopen(url, timeout=1.5)
                        healthy = True
                        break
                    except Exception:
                        _t.sleep(0.5)
                if healthy:
                    print(f"dashboard healthy: http://{host}:{s.server.port}")
                else:
                    # explain *why* it is not healthy instead of a bare timeout
                    print(f"warning: dashboard did not become healthy at "
                          f"http://{host}:{s.server.port}", file=sys.stderr)
                    try:
                        with _ur.urlopen(url, timeout=2) as r:
                            import json as _j
                            h = _j.loads(r.read().decode("utf-8"))
                        bad = [f"{k}: {v.get('reason', v.get('status'))}"
                               for k, v in (h.get("components") or {}).items()
                               if v.get("status") == "down"]
                        for b in bad or ["health endpoint returned no components"]:
                            print(f"  - {b}", file=sys.stderr)
                    except Exception as e:
                        print(f"  - could not read {url}: {e}", file=sys.stderr)
            except Exception as e:
                print(f"health check skipped: {e}", file=sys.stderr)
        ui.finish(ok)
        return 0 if ok else 1

    return SplashApp(args, run_args).run()


if __name__ == "__main__":
    raise SystemExit(main())
