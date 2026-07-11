"""
Test the new short flags + config-file flow end-to-end:
1. Start benchmark on a real port
2. Generate HARs with the real URL
3. Generate a config file via `adect init`
4. Run `adect quick config.yaml -yA`
5. Verify reports
"""

from __future__ import annotations

import sys
import json
import socket
import subprocess
import time
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_for(port: int, timeout: float = 10.0):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        try:
            r = httpx.get(f"http://127.0.0.1:{port}/api/products/1", timeout=1.0)
            if r.status_code in (200, 401, 403):
                return
        except Exception:
            time.sleep(0.1)
    raise RuntimeError(f"Server on port {port} did not start")


@pytest.fixture(scope="module")
def server_and_hars(tmp_path_factory):
    port = _free_port()
    proc = subprocess.Popen(
        [sys.executable, "-c",
         f"import sys; sys.path.insert(0, {str(ROOT)!r}); "
         f"from benchmark.app import app; app.run(host='127.0.0.1', port={port}, debug=False, use_reloader=False)"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        _wait_for(port)
        base = f"http://127.0.0.1:{port}"

        from benchmark.app import auth_bundle_for, csrf_for
        har_dir = tmp_path_factory.mktemp("hars")
        har_paths = {}

        with httpx.Client(base_url=base) as client:
            for label in ("user_A", "user_B", "admin", "anon"):
                cookies, headers = auth_bundle_for(label)
                h = dict(headers)
                if cookies:
                    h["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
                if label != "anon":
                    h["X-CSRF-Token"] = csrf_for(label)

                paths_to_hit = {
                    "user_A": ["/api/orders/1001", "/api/orders/1002",
                               "/api/documents/a1b2c3d4-1111-2222-3333-444455556666",
                               "/api/messages", "/api/profile", "/api/me", "/api/products/1"],
                    "user_B": ["/api/orders/2001", "/api/orders/2002",
                               "/api/documents/b2c3d4e5-aaaa-bbbb-cccc-ddddeeeeffff",
                               "/api/messages", "/api/profile", "/api/me", "/api/products/1"],
                    "admin": ["/api/admin/logs", "/api/admin/users", "/api/orders/1001",
                              "/api/orders/2001", "/api/products/1", "/api/me"],
                    "anon": ["/api/products/1", "/api/products/2"],
                }[label]

                har_entries = []
                for path in paths_to_hit:
                    r = client.get(path, headers=h)
                    har_entries.append({
                        "request": {
                            "method": "GET",
                            "url": f"{base}{path}",
                            "headers": [{"name": k, "value": v} for k, v in h.items()],
                            "cookies": [{"name": k, "value": v} for k, v in cookies.items()],
                        },
                        "response": {
                            "status": r.status_code,
                            "headers": [{"name": k, "value": v} for k, v in r.headers.items()],
                            "content": {"text": r.text, "mimeType": r.headers.get("Content-Type", "")},
                        },
                    })

                har = {"log": {"version": "1.2",
                                "creator": {"name": "test", "version": "1.0"},
                                "entries": har_entries}}
                p = har_dir / f"{label}.har"
                p.write_text(json.dumps(har))
                har_paths[label] = str(p)

        yield base, har_paths, port
    finally:
        proc.terminate()
        proc.wait(timeout=5)


class TestIdentitySpecParsing:
    """The '|'-delimited identity spec must parse header values with colons
    (Authorization: Bearer …) and the optional v2 attributes."""

    def test_bearer_header_is_parsed(self):
        from adect.cli import _parse_identity_spec
        p = _parse_identity_spec("user_A|user|session=abc|Authorization:Bearer tok_A|X-CSRF-Token|csrf_A")
        assert p["cookies"] == {"session": "abc"}
        assert p["headers"] == {"Authorization": "Bearer tok_A"}
        assert p["csrf_header"] == "X-CSRF-Token"
        assert p["csrf_value"] == "csrf_A"

    def test_legacy_colon_format_is_rejected(self):
        import click
        from adect.cli import _parse_identity_spec
        with pytest.raises(click.BadParameter):
            _parse_identity_spec("user_A:user:session=abc")

    def test_v2_attributes(self):
        from adect.cli import _parse_identity_spec, _build_registry
        from adect.models import AdminTier, Role
        spec = ("user_A|user|session=abc|Authorization:Bearer tok|X-CSRF-Token|csrf"
                "|admin_tier=staff|tenants=acme,globex|roles=acme:editor,globex:viewer")
        p = _parse_identity_spec(spec)
        assert p["admin_tier"] == AdminTier.STAFF
        assert p["tenants"] == ("acme", "globex")
        assert p["roles"] == [("acme", Role.EDITOR), ("globex", Role.VIEWER)]
        ident = _build_registry([p], base_url="").get("user_A")
        assert ident.admin_tier == AdminTier.STAFF
        assert ident.tenants == ("acme", "globex")
        assert ident.role_in("acme") == Role.EDITOR

    def test_v2_attributes_optional(self):
        from adect.cli import _parse_identity_spec
        p = _parse_identity_spec("user_A|user|session=abc")
        assert p["admin_tier"] is None and p["tenants"] == () and p["roles"] == []


class TestShortFlags:
    """Test the new short-flag syntax for `adect scan`."""

    def test_scan_with_short_flags(self, server_and_hars, tmp_path):
        """Equivalent to the long form, but with -t -s -i -H -o -y -A -r."""
        base, hars, port = server_and_hars
        from click.testing import CliRunner
        from adect.cli import main

        runner = CliRunner()
        result = runner.invoke(main, [
            "scan",
            "-t", base,
            "-s", f"127.0.0.1:/",
            "-i", "user_A|user|session=sess_alice_4d2c|Authorization:Bearer tok_alice_7f3a|X-CSRF-Token|csrf_alice_9b1e",
            "-i", "user_B|user|session=sess_bob_5e3d|Authorization:Bearer tok_bob_8e4f|X-CSRF-Token|csrf_bob_0c2f",
            "-i", "admin|admin|session=sess_admin_0|Authorization:Bearer tok_admin_root|X-CSRF-Token|csrf_admin_1",
            "-H", f"user_A:{hars['user_A']}",
            "-H", f"user_B:{hars['user_B']}",
            "-H", f"admin:{hars['admin']}",
            "-H", f"anon:{hars['anon']}",
            "-o", str(tmp_path / "reports"),
            "-r", "50",
            "-y", "-A",
        ])
        assert result.exit_code == 0, result.output
        assert "CONFIRMED" in result.output
        assert (tmp_path / "reports" / "adect-report.json").exists()

    def test_scan_auto_scope(self, server_and_hars, tmp_path):
        """Without -s, scope is auto-derived from -t."""
        base, hars, port = server_and_hars
        from click.testing import CliRunner
        from adect.cli import main

        runner = CliRunner()
        result = runner.invoke(main, [
            "scan",
            "-t", base,
            # No -s! Should auto-derive "127.0.0.1:/"
            "-i", "user_A|user|session=sess_alice_4d2c|Authorization:Bearer tok_alice_7f3a|X-CSRF-Token|csrf_alice_9b1e",
            "-i", "user_B|user|session=sess_bob_5e3d|Authorization:Bearer tok_bob_8e4f|X-CSRF-Token|csrf_bob_0c2f",
            "-H", f"user_A:{hars['user_A']}",
            "-H", f"user_B:{hars['user_B']}",
            "-o", str(tmp_path / "reports"),
            "-r", "50",
            "-y", "-A",
        ])
        assert result.exit_code == 0, result.output
        assert "Auto-scope" in result.output or "CONFIRMED" in result.output

    def test_dry_run_short(self, server_and_hars, tmp_path):
        """-n for dry-run."""
        base, hars, port = server_and_hars
        from click.testing import CliRunner
        from adect.cli import main

        runner = CliRunner()
        result = runner.invoke(main, [
            "scan",
            "-t", base,
            "-i", "user_A|user|session=x",
            "-H", f"user_A:{hars['user_A']}",
            "-n",  # dry-run, no -y needed
        ])
        assert result.exit_code == 0, result.output
        assert "DRY RUN" in result.output


class TestConfigFile:
    """Test the `adect quick <config.yaml>` flow."""

    def test_init_writes_config(self, tmp_path):
        """`adect init path.yaml` writes a sample config."""
        from click.testing import CliRunner
        from adect.cli import main

        cfg_path = tmp_path / "target.yaml"
        runner = CliRunner()
        result = runner.invoke(main, ["init", str(cfg_path)])
        assert result.exit_code == 0
        assert cfg_path.exists()
        content = cfg_path.read_text()
        assert "target:" in content
        assert "identities:" in content
        assert "hars:" in content

    def test_quick_from_config(self, server_and_hars, tmp_path):
        """`adect quick config.yaml -yA` runs the full scan."""
        base, hars, port = server_and_hars

        # Write a config file
        cfg = tmp_path / "target.yaml"
        cfg.write_text(f"""target: {base}
scope:
  - 127.0.0.1:/
identities:
  - user_A|user|session=sess_alice_4d2c|Authorization:Bearer tok_alice_7f3a|X-CSRF-Token|csrf_alice_9b1e
  - user_B|user|session=sess_bob_5e3d|Authorization:Bearer tok_bob_8e4f|X-CSRF-Token|csrf_bob_0c2f
  - admin|admin|session=sess_admin_0|Authorization:Bearer tok_admin_root|X-CSRF-Token|csrf_admin_1
hars:
  - user_A:{hars['user_A']}
  - user_B:{hars['user_B']}
  - admin:{hars['admin']}
  - anon:{hars['anon']}
report_format: json,markdown,html
report_dir: {tmp_path / 'reports'}
rps: 50
""")

        from click.testing import CliRunner
        from adect.cli import main

        runner = CliRunner()
        result = runner.invoke(main, ["quick", str(cfg), "-y"])
        assert result.exit_code == 0, result.output
        assert "CONFIRMED" in result.output
        assert (tmp_path / "reports" / "adect-report.json").exists()
        assert (tmp_path / "reports" / "adect-report.html").exists()

    def test_quick_with_redact_override(self, server_and_hars, tmp_path):
        """-R overrides config to enable redaction."""
        base, hars, port = server_and_hars
        cfg = tmp_path / "target.yaml"
        cfg.write_text(f"""target: {base}
scope:
  - 127.0.0.1:/
identities:
  - user_A|user|session=sess_alice_4d2c|Authorization:Bearer tok_alice_7f3a|X-CSRF-Token|csrf_alice_9b1e
  - user_B|user|session=sess_bob_5e3d|Authorization:Bearer tok_bob_8e4f|X-CSRF-Token|csrf_bob_0c2f
hars:
  - user_A:{hars['user_A']}
  - user_B:{hars['user_B']}
report_format: json
report_dir: {tmp_path / 'reports'}
rps: 50
""")
        from click.testing import CliRunner
        from adect.cli import main
        runner = CliRunner()
        result = runner.invoke(main, ["quick", str(cfg), "-y", "-R"])
        assert result.exit_code == 0, result.output
        j = json.loads((tmp_path / "reports" / "adect-report.json").read_text())
        for cf in j["confirmed_findings"]:
            if cf.get("curl"):
                assert "tok_alice_7f3a" not in cf["curl"], "redact should have masked tokens"
