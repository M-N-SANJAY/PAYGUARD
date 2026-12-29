"""CLI entrypoint for the PAYGUARD Python AP2 verification adapter."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from payguard_ap2.adapter import PayguardAp2Adapter
from payguard_ap2.fixtures import write_standard_ap2_fixtures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="payguard-ap2",
        description="PAYGUARD Phase 1 official AP2 verification adapter CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser(
        "verify-stdin",
        help="Read a payguard.ap2.v1 JSON request from stdin and emit response JSON to stdout",
    )

    gen = sub.add_parser(
        "generate-fixtures",
        help="Write deterministic official-schema AP2 JSON fixtures",
    )
    gen.add_argument(
        "--output-dir",
        type=Path,
        default=Path("fixtures/ap2"),
        help="Target directory for generated AP2 fixture JSON files",
    )

    args = parser.parse_args(argv)
    if args.command == "verify-stdin":
        raw_input = sys.stdin.read()
        output = PayguardAp2Adapter().process_json(raw_input)
        sys.stdout.write(output)
        sys.stdout.flush()
        return 0

    if args.command == "generate-fixtures":
        written = write_standard_ap2_fixtures(args.output_dir)
        for path in written:
            sys.stdout.write(f"Wrote {path}\n")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
