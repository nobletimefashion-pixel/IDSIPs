# -*- mode: python ; coding: utf-8 -*-
# Build (on Windows only, PyInstaller cannot cross-compile):
#   pip install pyinstaller
#   pyinstaller sentinelnet.spec
# Result: dist/SentinelNet/SentinelNet.exe (onefile).
# Ship models/random_forest.pkl next to the exe (kept outside to keep size down).

from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules

root = Path(SPECPATH)

# sklearn lazy-loads estimators (and pickles reference them by module path),
# so PyInstaller's static analysis misses them - the shipped hook only
# collects data files. Without these, loading random_forest.pkl dies with
# "No module named 'sklearn.ensemble._forest'".
_sklearn_dynamic = [
    m for m in collect_submodules("sklearn.ensemble")
    if ".tests" not in m
] + [
    "sklearn.pipeline",
    "sklearn.preprocessing",
    "sklearn.compose",
]

a = Analysis(
    ["bootstrap.py"],
    pathex=[str(root)],
    binaries=[],
    datas=[
        (str(root / "static"), "static"),
        (str(root / "requirements.txt"), "."),
        (str(root / "data" / "suricata" / "suricata-local.yaml"), "data/suricata"),
    ],
    hiddenimports=[
        "uvicorn.logging",
        "uvicorn.loops.auto",
        "uvicorn.loops.asyncio",
        "uvicorn.protocols.http.auto",
        "uvicorn.protocols.http.h11_impl",
        "uvicorn.protocols.websockets.auto",
        "uvicorn.lifespan.on",
        "sklearn.utils._typedefs",
        "sklearn.utils._waiting",
        "sklearn.neighbors._partition_nodes",
        *_sklearn_dynamic,
        "joblib",
        "pandas",
        "numpy",
        "yaml",
        "ldap3",
        "run",
        "backend.main",
        "backend.settings",
        "backend.pipeline",
        "backend.bootstrap",
        "backend.directory.ldap_provider",
        "backend.directory.winevent_provider",
        "backend.response.windows_firewall",
        "backend.response.linux_nft",
        "backend.detector",
        "backend.detector.isolation_forest",
        "backend.detector.isolationforest",
        "backend.detector.isolation_forest_detector",
        "backend.detector.random_forest",
        "backend.detector.model_meta",
        "backend.sensors.tshark_capture",
        "backend.sensors.flow_aggregator",
        "backend.sensors.suricata_tail",
        # native window (pywebview -> WebView2 via pythonnet on Windows)
        "webview",
        "webview.platforms.win32",
        "webview.platforms.winforms",
        "webview.platforms.edgechromium",
        "clr",
        "Python.Runtime",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "tkinter.test", "cefpython3", "PyQt5", "PyQt6",
              "PySide2", "PySide6"],
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="SentinelNet",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
