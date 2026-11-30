#!/usr/bin/env python3
"""SentinelNet entry point.

  python run.py                     real TShark capture + Suricata eve.json tailer (default)
  python run.py --live              same as the default
  python run.py --pcap sample.pcap  replay a pcap through the pipeline
  python run.py --demo              synthetic traffic, no sensors needed (UI work only)
"""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

if getattr(sys, "frozen", False):
    BASE = Path(sys.executable).resolve().parent
else:
    BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))


def _run_native(make_app, host: str, port: int, verbose: bool) -> int:
    """Serve in a background thread and show the dashboard in a native window.

    Raises when no GUI toolkit is available so the caller can fall back to
    browser mode before the app (model load, pipelines) is ever created.
    """
    import threading
    import time
    import urllib.request

    import uvicorn
    import webview  # ImportError -> caller falls back
    from webview.guilib import initialize as init_guilib

    init_guilib()  # fail fast: raises when neither WebView2 nor GTK/QT exists

    browse_host = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    url = f"http://{browse_host}:{port}"
    webview.create_window(
        "SentinelNet", url, width=1440, height=900, min_size=(960, 640),
    )

    server = uvicorn.Server(uvicorn.Config(
        make_app(), host=host, port=port,
        log_level="debug" if verbose else "info",
    ))
    thread = threading.Thread(target=server.run, name="uvicorn", daemon=True)
    thread.start()

    # wait for /api/health so the window never shows an error page
    healthy = False
    for _ in range(120):
        if not thread.is_alive():
            raise RuntimeError("server failed to start (see log above)")
        try:
            with urllib.request.urlopen(f"{url}/api/health", timeout=1.5) as resp:
                if resp.status == 200:
                    healthy = True
                    break
        except Exception:
            pass
        time.sleep(0.5)
    if not healthy:
        print("warning: /api/health not ready within 60s - opening anyway",
              file=sys.stderr)

    print(f"native window: {url} (close the window to stop the server)")
    try:
        webview.start()
    finally:
        server.should_exit = True
        thread.join(timeout=5)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="SentinelNet AI-NIDS & SOAR")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--demo", action="store_true",
                      help="synthetic traffic and incidents (no sensors)")
    mode.add_argument("--pcap", metavar="FILE",
                      help="replay a pcap through TShark, aggregator, model, policy")
    mode.add_argument("--live", action="store_true",
                      help="real TShark capture + Suricata eve.json tailer (default)")
    window = parser.add_mutually_exclusive_group()
    window.add_argument("--native", dest="native", action="store_true", default=None,
                        help="open the dashboard in a native OS window "
                             "(default: settings ui.native_window)")
    window.add_argument("--browser", dest="native", action="store_false",
                        help="open the dashboard in a browser tab")
    parser.add_argument("--config", default=str(BASE / "config.yaml"),
                        help="path to config.yaml")
    parser.add_argument("--host", help="override server.host")
    parser.add_argument("--port", type=int, help="override server.port")
    parser.add_argument("--interface",
                        help="override capture.interface (name from `tshark -D`, "
                             "or 'auto')")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
    )
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)

    from backend.main import create_app
    from backend.settings import Settings

    try:
        settings = Settings.load(args.config)
    except (FileNotFoundError, ValueError) as e:
        print(f"config error: {e}", file=sys.stderr)
        return 2

    mode_name = "live"
    pcap_path = None
    if args.demo:
        mode_name = "demo"
    elif args.pcap:
        mode_name = "pcap"
        pcap_path = str(Path(args.pcap).resolve())
        if not Path(pcap_path).exists():
            print(f"pcap not found: {pcap_path}", file=sys.stderr)
            return 2

    host = args.host or settings.server.host
    port = args.port or settings.server.port
    native = settings.ui.native_window if args.native is None else args.native
    if args.interface:
        settings.capture.interface = args.interface

    # honest startup banner: what will run, and why any piece might not
    from backend import discovery

    tshark = discovery.find_tshark(settings.capture.tshark_path)
    if mode_name == "live":
        if tshark:
            print(f"capture: tshark = {tshark}")
        else:
            print("capture: tshark NOT FOUND - live capture will be down "
                  "(install Wireshark/wireshark-cli); --demo/--pcap unaffected")
    if not settings.response.dry_run:
        eff, note = None, ""
        try:
            from backend.response.base import build_adapter

            probe = build_adapter(settings.response.adapter, dry_run=False)
            eff, note = probe.inline_effective(settings.response.topology)
        except Exception:
            pass
        if eff is False:
            print(f"response: LIVE isolation configured but ADVISORY ONLY - {note}")

    print(f"SentinelNet starting in {mode_name} mode on http://{host}:{port}")
    if settings.response.dry_run:
        print("response: dry-run (no host will actually be isolated)")
    else:
        print(f"response: LIVE isolation via {settings.response.adapter}")

    def make_app():
        return create_app(settings, mode=mode_name, pcap_path=pcap_path)

    if native:
        try:
            return _run_native(make_app, host, port, args.verbose)
        except Exception as e:  # ImportError, no GUI toolkit, window failure
            print(f"native window unavailable ({e})", file=sys.stderr)
        # browser fallback: the bootstrapper skips webbrowser.open in native
        # mode, so open the tab here or the user would see nothing
        # (on a headless box there is no browser - just print the URL)
        from backend import discovery

        browse_host = "127.0.0.1" if host in ("0.0.0.0", "::") else host
        url = f"http://{browse_host}:{port}"
        if discovery.is_headless():
            print(f"headless environment - dashboard at {url}")
        else:
            import webbrowser

            webbrowser.open(url)

    import uvicorn
    uvicorn.run(make_app(), host=host, port=port,
                log_level="debug" if args.verbose else "info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
