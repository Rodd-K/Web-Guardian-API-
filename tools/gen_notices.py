"""Write THIRD_PARTY_NOTICES.txt: every library the program ships, with its licence text.

The licences of FastAPI, Starlette, Pydantic, uvicorn, cryptography and friends (MIT, BSD, Apache-2.0)
all allow commercial use, but they require that you pass on their copyright and licence notices
with the program. This file does that. Run it in the same environment you build in.
"""

import re
import sys
from importlib import metadata
from pathlib import Path

# uvicorn[standard] pulls in these extras; PyInstaller bundles whichever are installed (some are Linux/macOS only)
ROOTS = ["fastapi", "uvicorn", "pydantic", "cryptography", "pyinstaller",
         "uvloop", "httptools", "websockets", "watchfiles", "pyyaml", "python-dotenv"]


def closure(roots):
    seen, todo = {}, list(roots)
    while todo:
        name = re.split(r"[ ;<>=!~\[(]", todo.pop())[0].lower().replace("_", "-")
        if not name or name in seen:
            continue
        try:
            dist = metadata.distribution(name)
        except metadata.PackageNotFoundError:
            continue        # optional extras that are not installed
        seen[name] = dist
        todo += [r for r in (dist.requires or []) if "extra ==" not in r]
    return seen


def licence_files(dist):
    out = []
    for f in dist.files or []:
        if re.search(r"(^|/)(LICEN[CS]E|COPYING|NOTICE)[^/]*$", str(f), re.I):
            try:
                out.append((str(f.name), Path(str(f.locate())).read_text(encoding="utf-8", errors="replace")))
            except OSError:
                pass
    return out


def main(target: str) -> None:
    lines = ["THIRD-PARTY SOFTWARE NOTICES", "=" * 28,
             "webGuardian includes the following open-source software. Each is used under its own licence,",
             "reproduced below. PyInstaller (which packages the program) is GPL-2.0-or-later WITH a special",
             "exception that allows the programs it builds to be distributed under any licence.", ""]
    for name, dist in sorted(closure(ROOTS).items()):
        meta = dist.metadata
        lic = meta.get("License-Expression") or (meta.get("License") or "").split("\n")[0][:80] or "see licence text"
        lines += ["-" * 72, f"{meta['Name']} {meta['Version']}  --  {lic}", meta.get("Home-page") or "", ""]
        for fname, text in licence_files(dist):
            lines += [f"[{fname}]", text.strip(), ""]
    Path(target).write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {target} ({len(lines)} lines)")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "THIRD_PARTY_NOTICES.txt")
