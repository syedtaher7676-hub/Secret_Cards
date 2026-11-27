#!/usr/bin/env python3
"""CLI entrypoint for the Rakshak offline healthcare privacy firewall."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from rakshak.pipeline import run_pipeline


def _clean_cli_path(raw: str) -> Path:
    if sys.platform == "win32" and len(raw) >= 2 and raw[0] == "'" and raw[-1] == "'":
        raw = raw[1:-1]
    return Path(raw)


def main() -> int:
    parser = argparse.ArgumentParser(description="Rakshak offline multilingual privacy firewall")
    parser.add_argument("--input", required=True, help="Read-only input directory")
    parser.add_argument("--output", required=True, help="Output directory")
    args = parser.parse_args()

    here = Path(__file__).resolve().parent
    policy_env = os.environ.get("RAKSHAK_POLICY", "config/policy.yaml")
    policy_path = Path(policy_env)
    if not policy_path.is_absolute():
        policy_path = here / policy_path

    return run_pipeline(_clean_cli_path(args.input), _clean_cli_path(args.output), policy_path)


if __name__ == "__main__":
    raise SystemExit(main())
