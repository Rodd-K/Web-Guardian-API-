"""Build the webGuardian program for THIS operating system. Works the same on Windows and Linux.

    python tools/build_release.py            tests -> PyInstaller -> notices -> smoke test -> archive
    python tools/build_release.py --skip-tests

PyInstaller cannot build a Windows program on Linux (or the reverse): run this once ON each system,
or let the GitHub Actions workflow (.github/workflows/build.yml) do both for you.
Result: release/webGuardian-<version>-<windows|linux>-<cpu>.zip  (or .tar.gz on Linux)
"""

import argparse
import platform
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from app import __version__  # noqa: E402


def run(*cmd, **kw):
    print("\n$ " + " ".join(str(c) for c in cmd), flush=True)
    subprocess.run([str(c) for c in cmd], check=True, cwd=ROOT, **kw)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--skip-tests", action="store_true")
    args = parser.parse_args()

    system = "windows" if sys.platform.startswith("win") else "linux" if sys.platform.startswith("linux") else sys.platform
    cpu = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "arm64", "aarch64": "arm64"}.get(platform.machine().lower(), platform.machine().lower())
    exe_name = "webGuardian.exe" if system == "windows" else "webGuardian"
    build, dist, release = ROOT / "build", ROOT / "dist", ROOT / "release"

    if not args.skip_tests:
        run(sys.executable, "-m", "pytest", "-q")
    shutil.rmtree(build, ignore_errors=True)
    shutil.rmtree(dist, ignore_errors=True)
    run(sys.executable, "-m", "PyInstaller", "--noconfirm", "webguardian.spec")

    folder = dist / "webGuardian"
    run(sys.executable, "tools/gen_notices.py", folder / "THIRD_PARTY_NOTICES.txt")
    text = (ROOT / "packaging" / "README_FIRST.txt").read_text(encoding="utf-8")
    text = text.replace("{VERSION}", __version__).replace("{EXE}", exe_name)
    (folder / "README_FIRST.txt").write_text(text, encoding="utf-8")

    run(sys.executable, "tools/smoke_test.py", folder / exe_name)   # a package that does not run is not a product

    release.mkdir(exist_ok=True)
    base = f"webGuardian-{__version__}-{system}-{cpu}"
    if system == "windows":
        archive = release / (base + ".zip")
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            for f in folder.rglob("*"):
                if f.is_file():
                    z.write(f, Path("webGuardian") / f.relative_to(folder))
    else:
        archive = release / (base + ".tar.gz")
        with tarfile.open(archive, "w:gz") as t:
            t.add(folder, arcname="webGuardian")    # tar keeps the "executable" permission
    print(f"\nBuilt {archive}  ({archive.stat().st_size / 1_048_576:.1f} MB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
