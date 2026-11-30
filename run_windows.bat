@echo off
REM SentinelNet launcher for Windows (run from the sentinelnet folder).
REM Venv auto-detection: .venv > .rehan > any venv found here > system python.
setlocal
set PY=
if exist ".venv\Scripts\python.exe" (
    set PY=.venv\Scripts\python.exe
) else if exist ".rehan\Scripts\python.exe" (
    set PY=.rehan\Scripts\python.exe
) else (
    for %%D in (*) do (
        if exist "%%D\Scripts\python.exe" if not defined PY set PY=%%D\Scripts\python.exe
    )
)
if not defined PY set PY=python
%PY% bootstrap.py %*
