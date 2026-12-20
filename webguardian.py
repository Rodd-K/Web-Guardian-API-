"""Entry point used by the packaged program (PyInstaller starts here)."""

import multiprocessing

from app.launcher import main

if __name__ == "__main__":
    multiprocessing.freeze_support()   # needed on Windows for frozen programs
    raise SystemExit(main())
