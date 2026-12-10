#!/usr/bin/env python3
"""Run unprivileged repository checks; --full includes all Go HTTP/CLI tests."""

import argparse
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
FAST_PACKAGES = [
    "./internal/model", "./internal/config", "./internal/auth", "./internal/artifact",
    "./internal/atomicfile", "./internal/portable", "./internal/network",
    "./internal/store", "./internal/service",
]


def run(command):
    print("+ " + " ".join(command), flush=True)
    subprocess.run(command, cwd=ROOT, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--full", action="store_true", help="Include the slower HTTP and CLI regression suite")
    parser.add_argument("--node-image", help="Use an existing local Docker image instead of a host Node binary")
    args = parser.parse_args()

    # Explicit roots exclude ignored working notes and private fixture programs.
    source_roots = ["cmd", "internal", "scripts/netfixture"]
    unformatted = subprocess.check_output(["gofmt", "-l", *source_roots], cwd=ROOT, text=True)
    if unformatted.strip():
        raise SystemExit("Run gofmt on:\n" + unformatted)
    run([sys.executable, "scripts/format_web.py", "--check"])
    run(["sh", "scripts/build-client.sh"])
    packages = ["./internal/...", "./cmd/..."] if args.full else FAST_PACKAGES
    run(["go", "test", *packages])
    if not args.full:
        run(["go", "test", "./internal/httpapi", "./cmd/...", "-run", "^$"])
    run(["go", "vet", "./internal/...", "./cmd/..."])
    node = ["node"]
    if args.node_image:
        node = ["docker", "run", "--rm", "--pull", "never", "--network", "none",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                "-v", f"{ROOT / 'web'}:/src/web:ro,Z",
                "-v", f"{ROOT / 'tests/web'}:/src/tests/web:ro,Z",
                "-w", "/src", args.node_image, "node"]
    run([*node, "--test", "tests/web/modules.test.mjs"])
    run([sys.executable, "scripts/check_installer.py"])
    print("Repository checks passed", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (subprocess.CalledProcessError, FileNotFoundError) as error:
        raise SystemExit(str(error)) from error
