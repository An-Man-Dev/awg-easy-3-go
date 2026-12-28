#!/usr/bin/env python3
"""Format web JavaScript and CSS; --check reports changes without writing files."""

import argparse
from pathlib import Path

import cssbeautifier
import jsbeautifier

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Exit with status 1 if formatting is needed")
    args = parser.parse_args()
    changed = False

    for path in sorted((ROOT / "web").rglob("*")):
        if path.suffix not in (".js", ".css"):
            continue
        formatter = jsbeautifier if path.suffix == ".js" else cssbeautifier
        options = formatter.default_options()
        options.indent_size = 2
        options.end_with_newline = True
        if path.suffix == ".js":
            options.preserve_newlines = True
            options.max_preserve_newlines = 2
            options.keep_array_indentation = False
            options.wrap_line_length = 0
        else:
            options.selector_separator_newline = True
            options.newline_between_rules = True

        original = path.read_text(encoding="utf-8")
        formatted = formatter.beautify(original, options)
        if original == formatted:
            continue
        changed = True
        print(f'{"Needs formatting" if args.check else "Formatted"}: {path.relative_to(ROOT)}')
        if not args.check:
            path.write_text(formatted, encoding="utf-8")

    return 1 if args.check and changed else 0


if __name__ == "__main__":
    raise SystemExit(main())
