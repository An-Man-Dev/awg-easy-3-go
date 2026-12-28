#!/usr/bin/env python3
"""Run the browser smoke fixture in an existing local Chromium Docker image."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="Local image containing the chromium executable")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="awg-web-check-") as temporary:
        root = Path(temporary)
        root.chmod(0o755)
        shutil.copytree(ROOT / "web", root / "web")
        shutil.copyfile(ROOT / "tests/web/smoke.js", root / "web/smoke.js")
        page = root / "web/index.html"
        html = page.read_text().replace('  <script src="/wasm_exec.js" defer></script>', '')
        html = html.replace('  <script type="module"', '  <script src="./smoke.js"></script>\n  <script type="module"')
        html = html.replace('src="/', 'src="./').replace('href="/', 'href="./')
        page.write_text(html)
        result = subprocess.run([
            "docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true", "-v", f"{root}:/fixture:ro,Z",
            "--entrypoint", "chromium", args.image, "--headless", "--no-sandbox",
            "--disable-dev-shm-usage", "--disable-gpu", "--allow-file-access-from-files", "--no-first-run",
            "--virtual-time-budget=5000", "--dump-dom", "file:///fixture/web/index.html",
        ], capture_output=True, text=True, timeout=60)
        if result.returncode or 'data-smoke="passed"' not in result.stdout:
            # The fixture has only synthetic data. Report its error, not the complete DOM.
            import re
            error = re.search(r'<pre id="smoke-error">(.*?)</pre>', result.stdout, re.S)
            raise SystemExit(error.group(1) if error else result.stderr[-2000:] or "Browser fixture did not finish")
        print("Browser smoke: passed (modules, settings, accounts, confirmation, logout)")


if __name__ == "__main__":
    main()
