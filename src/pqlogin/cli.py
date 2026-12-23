"""Command line: set up, add users, rotate keys, run the server."""

import argparse
import getpass
import logging
import sys

import uvicorn

from .app import create_app
from .config import DEFAULT_ALG, SUPPORTED_ALGS, Settings
from .keystore import KeyStore, KeyStoreError
from .users import ROLES, UserStore


def main() -> None:
    parser = argparse.ArgumentParser(prog="pqlogin")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init", help="create the first signing key")
    p.add_argument("--alg", choices=SUPPORTED_ALGS, default=DEFAULT_ALG)

    p = sub.add_parser("add-user", help="create an account")
    p.add_argument("name")
    p.add_argument("--role", choices=ROLES, action="append", default=[])
    p.add_argument("--password-stdin", action="store_true", help="read the password from stdin")

    p = sub.add_parser("rotate", help="make a new signing key")
    p.add_argument("--alg", choices=SUPPORTED_ALGS, help="default: keep the current one")
    p.add_argument("--emergency", action="store_true", help="also drop old keys right now")

    sub.add_parser("keys", help="list usable keys")

    p = sub.add_parser("serve", help="run the API")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8000)

    args = parser.parse_args()
    try:
        run(args, Settings.from_env())
    except (KeyStoreError, ValueError) as e:
        sys.exit(f"error: {e}")


def run(args: argparse.Namespace, settings: Settings) -> None:
    store = KeyStore(settings)
    if args.command == "init":
        key = store.init(args.alg)
        print(f"created {key['alg']} key {key['kid']}")
    elif args.command == "add-user":
        if args.password_stdin:
            password = sys.stdin.readline().rstrip("\r\n")
        else:
            password = getpass.getpass("Password: ")
            if password != getpass.getpass("Repeat password: "):
                raise ValueError("passwords do not match")
        UserStore(settings.users_file).add(args.name, password, args.role or ["user"])
        print(f"added {args.name}")
    elif args.command == "rotate":
        key = store.rotate(args.alg, args.emergency)
        print(f"now signing with {key['alg']} key {key['kid']}")
    elif args.command == "keys":
        active = store.active()["kid"]
        for key in store.public_jwks()["keys"]:
            state = "active" if key["kid"] == active else "retiring"
            print(f"{key['alg']:<10} {state:<9} {key['kid']}")
    elif args.command == "serve":
        logging.basicConfig(level=logging.INFO)
        uvicorn.run(create_app(settings), host=args.host, port=args.port)


if __name__ == "__main__":
    main()
