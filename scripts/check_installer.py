#!/usr/bin/env python3
"""Exercise installer control flow with fake Docker/Git and private temp paths.

Never deploys containers or touches /opt. Only the root/TUN preconditions and
installation path are replaced in a temporary script copy; the installer logic,
configuration parser, file writes, update path, and output are executed by bash.
Real Docker/VPN behavior is tested separately by integration_test.py.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    with tempfile.TemporaryDirectory(prefix="awg-installer-check-") as temp:
        root = Path(temp)
        installed = root / "installed"
        source = (ROOT / "install.sh").read_text()
        for condition in [
            "[[ $EUID == 0 ]] || die 'Run this installer as root.'",
            "[[ -c /dev/net/tun ]] || die '/dev/net/tun is required.'",
        ]:
            assert source.count(condition) == 1, "Installer precondition changed; review harness"
            source = source.replace(condition, ": # precondition omitted in isolated harness")
        source = source.replace("/opt/awg-panel", str(installed))
        template = root / "template"
        template.mkdir()
        (template / "web").mkdir()
        (template / "web/index.html").write_text("test UI")
        (template / "go.mod").write_text("module fixture\n")
        (template / "Dockerfile").write_text("FROM scratch\n")
        (template / "install.sh").write_text(source)
        commands = root / "bin"
        commands.mkdir()
        helper = f"#!{sys.executable}\n" + '''
import json, os, pathlib, shutil, sys
assert "AWG_PASSWORD" not in os.environ
args = sys.argv[1:]
name = pathlib.Path(sys.argv[0]).name
with open(os.environ['MOCK_LOG'], 'a') as out:
    out.write(json.dumps([name, *args]) + '\\n')
if name == 'git':
    if args[0] == 'clone':
        shutil.copytree(os.environ['MOCK_TEMPLATE'], args[-1])
    elif 'symbolic-ref' in args:
        if os.environ.get('MOCK_DETACHED'):
            raise SystemExit(1)
        print('refs/heads/' + os.environ.get('MOCK_BRANCH', 'main'))
    elif '--show-toplevel' in args:
        print(os.environ.get('MOCK_ROOT', args[1]))
    elif '--verify' in args:
        print("a" * 40)
        raise SystemExit(int(os.environ.get('MOCK_UNBORN', '0')))
    else:
        raise SystemExit('Unexpected Git operation')
elif name == 'docker':
    if '--check-state' in args and os.environ.get('MOCK_INCOMPATIBLE'):
        raise SystemExit(1)
    if args[:2] == ['compose', 'up'] and os.environ.get('MOCK_FAIL_ONCE'):
        marker = pathlib.Path(os.environ['MOCK_FAIL_ONCE'])
        if not marker.exists():
            marker.touch()
            raise SystemExit(1)
    if args[:2] == ['network', 'inspect']:
        raise SystemExit(1)
    if args[:2] == ['image', 'inspect']:
        print('25000000')
    if '--bootstrap' in args:
        print('PRIVATE_BOOTSTRAP_SENTINEL')
elif name == 'ip':
    raise SystemExit(1)
'''
        for name in ["docker", "git", "ip"]:
            path = commands / name
            path.write_text(helper)
            path.chmod(0o700)
        log = root / "commands.jsonl"
        env = {k: v for k, v in os.environ.items() if not k.startswith("AWG_")}
        env.update(PATH=str(commands) + os.pathsep + env["PATH"],
                   MOCK_LOG=str(log), MOCK_TEMPLATE=str(template))
        config = root / "install.conf"
        config.write_text("AWG_HOST=vpn.example.com\nAWG_EXTERNAL_PANEL_BIND=0.0.0.0:8881\n"
                          "AWG_PUBLIC_ORIGIN=https://panel.example.com\nAWG_IPV6_MODE=disabled\n")
        checkout = root / "checkout"
        shutil.copytree(template, checkout)
        (checkout / ".git").mkdir()

        def run(path, *args, overrides=None, success=True):
            run_env = dict(env, **(overrides or {}))
            result = subprocess.run(["bash", str(path), *args], env=run_env, cwd=root,
                                    stdin=subprocess.DEVNULL, capture_output=True, text=True)
            assert (result.returncode == 0) == success, "Unexpected installer result: " + result.stderr
            assert "PRIVATE_BOOTSTRAP_SENTINEL" not in result.stdout + result.stderr
            return result.stdout + result.stderr

        with config.open("a") as out:
            out.write('AWG_PASSWORD="quoted-password"\n')
        # Simulate initialization followed by a failed health check.
        run(checkout / "install.sh", "--config", str(config), overrides={
            "MOCK_FAIL_ONCE": str(root / "failed-first")}, success=False)
        first_password = (installed / "admin-password").read_bytes()
        assert first_password == b'"quoted-password"' and (installed / "install.conf").exists()
        config.write_text(config.read_text().split("AWG_PASSWORD=")[0])
        (installed / "data/panel.db").write_text("initialized")
        initial_output = run(checkout / "install.sh", "--config", str(config))
        assert (installed / "admin-password").read_bytes() == first_password
        (installed / "data/panel.db").unlink()
        run(installed / "install.sh", "--update", success=False)
        assert not (installed / "data/panel.db").exists()
        password = (installed / "admin-password").read_text()
        assert len(password) >= 12 and password not in initial_output
        assert 'AWG_PASSWORD=' not in (installed / 'install.conf').read_text()
        assert password not in (installed / 'install.conf').read_text()
        assert 'admin-password' not in (installed / 'docker-compose.yml').read_text()
        assert "--bootstrap" in initial_output, "Explicit export instructions missing"
        assert 'header Strict-Transport-Security "max-age=31536000"' in initial_output
        assert not checkout.exists(), "Production source cleanup did not run"
        assert "mem_limit: 256m" in (installed / "docker-compose.yml").read_text()
        assert (installed / "admin-password").stat().st_mode & 0o777 == 0o600
        state = installed / "data/panel.db"
        state.write_text("PRIVATE_STATE_SENTINEL")

        for name, options in [
            ("archive", {}),
            ("development", {"MOCK_BRANCH": "dev"}),
            ("detached", {"MOCK_DETACHED": "1"}),
            ("unborn", {"MOCK_UNBORN": "1"}),
            ("nested", {"MOCK_ROOT": str(root)}),
        ]:
            folder = root / name
            shutil.copytree(template, folder)
            destination = root / ("installed-" + name)
            installer = folder / "install.sh"
            installer.write_text(source.replace(str(installed), str(destination)))
            options["MOCK_LOG"] = str(root / "source-checks.jsonl")
            if name != "archive":
                (folder / ".git").mkdir()
            unrelated = folder / "personal.txt"
            unrelated.write_text("keep me")
            run(installer, "--config", str(config), overrides=options)
            if name == "archive":
                assert (destination / "install.sh").is_file()
                initial = (destination / "admin-password").read_bytes()
                (destination / "data/panel.db").write_text("initialized")
                run(installer, "--config", str(config), overrides=options)
                assert (destination / "admin-password").read_bytes() == initial
            assert unrelated.read_text() == "keep me", name
        print("PASS: only a verified main checkout is removed; archives and unrelated files survive")

        # Existing releases have no memory setting in their saved config.
        saved = installed / "install.conf"
        saved.write_text("\n".join(line for line in saved.read_text().splitlines()
                                   if not line.startswith("AWG_MEMORY_LIMIT=")) + "\n")
        output = run(installed / "install.sh", "--update")
        assert password not in output and "--bootstrap" not in output
        assert (installed / "admin-password").read_text() == password
        assert state.read_text() == "PRIVATE_STATE_SENTINEL"
        assert "mem_limit: 256m" in (installed / "docker-compose.yml").read_text()
        run(installed / "install.sh", "--update", overrides={"AWG_MEMORY_LIMIT": "512m"})
        assert "mem_limit: 512m" in (installed / "docker-compose.yml").read_text()
        # A failed candidate must restore all installation components and start
        # the previous image, while leaving the database untouched.
        paths = [installed / name for name in
                 ["docker-compose.yml", "install.conf", "admin-password", "install.sh"]]
        components = [path.read_bytes() for path in paths]
        old_web = os.readlink(installed / "web")
        output = run(installed / "install.sh", "--update", overrides={
            "AWG_MEMORY_LIMIT": "768m", "MOCK_FAIL_ONCE": str(root / "failed")}, success=False)
        assert [path.read_bytes() for path in paths] == components
        assert os.readlink(installed / "web") == old_web
        assert "Previous installation components restored" in output
        assert state.read_text() == "PRIVATE_STATE_SENTINEL"
        run(installed / "install.sh", "--update", overrides={
            "AWG_MEMORY_LIMIT": "768m", "MOCK_INCOMPATIBLE": "1"}, success=False)
        assert [path.read_bytes() for path in paths] == components
        assert os.readlink(installed / "web") == old_web
        assert not list(installed.glob(".rollback-*"))
        before = saved.read_bytes()
        for value in ["0", "0m", "-1g", "unlimited", "256m\nextra", "1m;false"]:
            run(installed / "install.sh", "--update", overrides={"AWG_MEMORY_LIMIT": value}, success=False)
            assert saved.read_bytes() == before
        run(installed / "install.sh", "--update", overrides={"AWG_EXTERNAL_PANEL_PUBLISH": "0.0.0.0:8881"}, success=False)
        run(installed / "install.sh", "--update", "--allow-insecure-http", overrides={"AWG_EXTERNAL_PANEL_PUBLISH": "192.0.2.1:8881"})
        assert '192.0.2.1:8881' in (installed / 'docker-compose.yml').read_text()
        run(installed / "install.sh", "--update", overrides={"AWG_PASSWORD": "ignored-password", "AWG_EXTERNAL_PANEL_PUBLISH": "127.0.0.1:8881"})
        assert (installed / "admin-password").read_text() == password
        mismatch = run(installed / "install.sh", "--update", "--expect-commit", "b" * 40, success=False)
        assert "does not match" in mismatch
        run(installed / "install.sh", "--update", "--expect-commit", "a" * 40)
        (installed / "admin-password").unlink()
        run(installed / "install.sh", "--update")
        assert not (installed / "admin-password").exists()
        calls = [json.loads(line) for line in log.read_text().splitlines()]
        assert sum("--initialize" in call for call in calls) == 2, "Only fresh install attempts may initialize"
        assert not any('prune' in call for call in calls)
        assert all('AWG_PASSWORD_FILE=/run/secrets/admin-password' in call for call in calls if '--initialize' in call)
        assert not any(call[0] == "docker" and "--bootstrap" in call for call in calls)
        run(installed / "install.sh", "--update", "--prune-docker")
        calls = [json.loads(line) for line in log.read_text().splitlines()]
        assert [call[1] for call in calls if "prune" in call] == ["image", "builder"]
        print("PASS: literal password, one-time secret mount, HTTP and prune opt-in, revision check")
        print("PASS: failed update restores components; incompatible state rejected before activation")
        print("PASS: install/update do not export secrets; explicit export hint; state/password preserved")
        print("PASS: HSTS snippet, memory default/override, old config migration, invalid settings rejected")


if __name__ == "__main__":
    main()
