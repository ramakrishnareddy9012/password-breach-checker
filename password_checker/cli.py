"""Command line entry point.

The password is read from a hidden prompt or from stdin, never from argv,
so it does not end up in the shell history or in the process list.
"""

from __future__ import annotations

import argparse
import getpass
import sys

from .breach import check_password
from .strength import evaluate


def read_password(from_stdin: bool) -> str:
    if from_stdin:
        return sys.stdin.readline().rstrip("\n")
    return getpass.getpass("Password (input hidden): ")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="password-check",
        description="Check password strength and known breaches without sending the password anywhere.",
    )
    parser.add_argument(
        "--stdin",
        action="store_true",
        help="read the password from stdin instead of prompting",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="skip the network call and use the bundled breach list only",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print the result as JSON",
    )
    args = parser.parse_args(argv)

    password = read_password(args.stdin)
    if not password:
        print("No password given.", file=sys.stderr)
        return 2

    report = evaluate(password)
    breach = check_password(password, allow_network=not args.offline)

    if args.json:
        import json

        payload = report.as_dict()
        payload["breach"] = {
            "checked": breach.checked,
            "count": breach.count,
            "source": breach.source,
            "error": breach.error,
        }
        print(json.dumps(payload, indent=2))
        return 0

    print(f"Length:   {report.length}")
    print(f"Entropy:  {report.entropy_bits:.1f} bits (upper bound)")
    print(f"Score:    {report.score}/4 - {report.label}")

    if breach.count:
        print(f"Breach:   seen {breach.count:,} times in known breaches ({breach.source})")
    elif breach.checked:
        print(f"Breach:   not found ({breach.source})")
    if breach.error:
        print(f"Note:     {breach.error}; fell back to the bundled list")

    if report.problems:
        print("\nProblems")
        for item in report.problems:
            print(f"  - {item}")
    print("\nWhat to do")
    for item in report.suggestions:
        print(f"  - {item}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
