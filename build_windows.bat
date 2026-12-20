@echo off
rem Build the Windows program. Needs Python 3.10+ from python.org (tick "Add to PATH"). Double-click or run: build_windows.bat
cd /d "%~dp0"
python -m venv .build-venv || goto :error
call .build-venv\Scripts\activate.bat
python -m pip install --quiet --upgrade pip || goto :error
pip install --quiet -r requirements.txt -r requirements-dev.txt pyinstaller || goto :error
python tools\build_release.py %* || goto :error
echo.
echo Done. Look in the "release" folder.
pause
exit /b 0
:error
echo.
echo BUILD FAILED - read the messages above.
pause
exit /b 1
