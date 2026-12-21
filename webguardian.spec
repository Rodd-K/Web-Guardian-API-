# PyInstaller recipe for the webGuardian program.  Build with:  pyinstaller --noconfirm webguardian.spec
# It makes a FOLDER (dist/webGuardian/) holding webGuardian(.exe) and everything it needs, so the
# customer needs no Python.  (A one-file .exe unpacks itself on every start, starts slower and is
# flagged by antivirus programs more often, so we ship a folder.)
from PyInstaller.utils.hooks import collect_submodules

hidden = (collect_submodules("uvicorn") + collect_submodules("app") + collect_submodules("lab")
          + ["h11", "anyio._backends._asyncio"])

a = Analysis(
    ["webguardian.py"],
    pathex=["."],
    datas=[("app/static", "app/static")],          # the browser UI files
    hiddenimports=hidden,
    excludes=["tkinter", "pytest", "httpx", "IPython", "matplotlib", "numpy", "pandas"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="webGuardian", console=True, upx=False,
          icon="packaging/webguardian.ico")
coll = COLLECT(exe, a.binaries, a.datas, name="webGuardian", upx=False)
