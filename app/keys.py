"""Manage API keys from the command line (no web server needed, you just need file access).

    python -m app.keys create "Acme SOC" --scopes scan,history,active
    python -m app.keys list
    python -m app.keys revoke 3

In the packaged program the same commands are:  webGuardian keys create "Acme SOC" ...

The key is printed ONCE when it is created. Only its hash is stored.
"""

import argparse
import sys

from app import auth
from app.config import get_settings
from app.storage import db


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="webGuardian keys", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create", help="make a new key")
    create.add_argument("name", help="who or what this key is for, e.g. 'Acme SOC'")
    create.add_argument("--scopes", default="scan,history", help=f"comma separated, from: {', '.join(auth.SCOPES)}")
    sub.add_parser("list", help="show all keys (never the secrets)")
    revoke = sub.add_parser("revoke", help="stop a key working")
    revoke.add_argument("id", type=int)
    args = parser.parse_args(argv)
    settings = get_settings()

    if args.command == "create":
        scopes = [s.strip() for s in args.scopes.split(",") if s.strip()]
        bad = [s for s in scopes if s not in auth.SCOPES]
        if bad or not scopes or not args.name.strip():
            print(f"Error: need a name and scopes from {auth.SCOPES}", file=sys.stderr)
            return 2
        made = auth.new_key(settings, args.name.strip()[:60], scopes)
        print(f"Key #{made['id']} for {made['name']}  (scopes: {', '.join(scopes)})")
        print(f"\n    {made['key']}\n")
        print("Copy it now. It is not stored and cannot be shown again.")
    elif args.command == "list":
        for k in db.list_keys(settings):
            state = "REVOKED" if k["revoked_at"] else "active"
            print(f"#{k['id']:<3} {state:8} {k['prefix']}...  {k['name']}  scopes={','.join(k['scopes'])}  last used: {k['last_used_at'] or 'never'}")
    else:
        print("Revoked." if db.revoke_key(settings, args.id, auth.now_iso()) else "No active key with that id.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
