"""
End-to-end CLI test: starts the benchmark on a real port, generates HARs with
the real URL, runs the CLI scan, and reads the generated reports.

This proves the CLI works against a real HTTP target (not just WSGI transport).
"""

from __future__ import annotations

import sys
import os
import json
import time
import socket
import subprocess
import httpx
import pytest
from pathlib import Path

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
def benchmark_server():
    port = _free_port()
    proc = subprocess.Popen(
        [sys.executable, "-c",
         f"import sys; sys.path.insert(0, {str(ROOT)!r}); "
         f"from benchmark.app import app; app.run(host='127.0.0.1', port={port}, debug=False, use_reloader=False)"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        _wait_for(port)
        yield port
    finally:
        proc.terminate()
        proc.wait(timeout=5)


@pytest.fixture(scope="module")
def benchmark_hars(benchmark_server, tmp_path_factory):
    """Generate HARs with the real server URL."""
    port = benchmark_server
    base = f"http://127.0.0.1:{port}"
    from benchmark.app import IDENTITIES, auth_bundle_for, csrf_for

    out_dir = tmp_path_factory.mktemp("hars")
    paths = {}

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
                            "creator": {"name": "e2e test", "version": "1.0"},
                            "entries": har_entries}}
            p = out_dir / f"{label}.har"
            p.write_text(json.dumps(har))
            paths[label] = str(p)

    return paths, base


class TestCLIEndToEnd:
    """Run the CLI scan against a real benchmark server."""

    def test_dry_run(self, benchmark_hars):
        """--dry-run should print the matrix without sending."""
        har_paths, base = benchmark_hars
        from click.testing import CliRunner
        from adect.cli import main

        runner = CliRunner()
        result = runner.invoke(main, [
            "scan",
            "--target", base,
            "--scope", f"127.0.0.1:/",
            "--identity", "user_A|user|session=sess_alice_4d2c|Authorization:Bearer tok_alice_7f3a|X-CSRF-Token|csrf_alice_9b1e",
            "--identity", "user_B|user|session=sess_bob_5e3d|Authorization:Bearer tok_bob_8e4f|X-CSRF-Token|csrf_bob_0c2f",
            "--identity", "admin|admin|session=sess_admin_0|Authorization:Bearer tok_admin_root|X-CSRF-Token|csrf_admin_1",
            "--har", f"user_A:{har_paths['user_A']}",
            "--har", f"user_B:{har_paths['user_B']}",
            "--har", f"admin:{har_paths['admin']}",
            "--har", f"anon:{har_paths['anon']}",
            "--dry-run",
        ])
        assert result.exit_code == 0, result.output
        assert "DRY RUN" in result.output
        assert "cross-fire attempts" in result.output

    def test_full_scan_with_reports(self, benchmark_hars, tmp_path):
        """Full scan: send requests, generate JSON + Markdown + HTML reports."""
        har_paths, base = benchmark_hars
        from click.testing import CliRunner
        from adect.cli import main

        report_dir = tmp_path / "reports"
        runner = CliRunner()
        result = runner.invoke(main, [
            "scan",
            "--target", base,
            "--scope", f"127.0.0.1:/",
            "--identity", "user_A|user|session=sess_alice_4d2c|Authorization:Bearer tok_alice_7f3a|X-CSRF-Token|csrf_alice_9b1e",
            "--identity", "user_B|user|session=sess_bob_5e3d|Authorization:Bearer tok_bob_8e4f|X-CSRF-Token|csrf_bob_0c2f",
            "--identity", "admin|admin|session=sess_admin_0|Authorization:Bearer tok_admin_root|X-CSRF-Token|csrf_admin_1",
            "--har", f"user_A:{har_paths['user_A']}",
            "--har", f"user_B:{har_paths['user_B']}",
            "--har", f"admin:{har_paths['admin']}",
            "--har", f"anon:{har_paths['anon']}",
            "--report-format", "json,markdown,html",
            "--report-dir", str(report_dir),
            "--rps", "50",
            "--i-am-authorized",
        ])
        assert result.exit_code == 0, result.output
        assert "CONFIRMED" in result.output

        # Reports exist
        assert (report_dir / "adect-report.json").exists()
        assert (report_dir / "adect-report.md").exists()
        assert (report_dir / "adect-report.html").exists()

        # JSON report has confirmed findings
        j = json.loads((report_dir / "adect-report.json").read_text())
        assert j["summary"]["confirmed"] > 0
        assert j["summary"]["confirmed_deduped"] >= 4  # at least 4 distinct endpoints
        # At least one Critical (orders IDOR)
        severities = [cf["severity"] for cf in j["confirmed_findings"]]
        assert "Critical" in severities

    def test_scan_refuses_without_authorization(self, benchmark_hars, tmp_path):
        """Without --i-am-authorized, scan must refuse (unless --dry-run)."""
        har_paths, base = benchmark_hars
        from click.testing import CliRunner
        from adect.cli import main

        runner = CliRunner()
        result = runner.invoke(main, [
            "scan",
            "--target", base,
            "--scope", f"127.0.0.1:/",
            "--identity", "user_A|user|session=x",
            "--har", f"user_A:{har_paths['user_A']}",
            "--report-dir", str(tmp_path / "reports"),
        ])
        assert result.exit_code == 2
        assert "AUTHORIZATION REQUIRED" in result.output

    def test_scan_redacts_pii(self, benchmark_hars, tmp_path):
        """--redact should remove PII from reports."""
        har_paths, base = benchmark_hars
        from click.testing import CliRunner
        from adect.cli import main

        report_dir = tmp_path / "reports_redacted"
        runner = CliRunner()
        result = runner.invoke(main, [
            "scan",
            "--target", base,
            "--scope", f"127.0.0.1:/",
            "--identity", "user_A|user|session=sess_alice_4d2c|Authorization:Bearer tok_alice_7f3a|X-CSRF-Token|csrf_alice_9b1e",
            "--identity", "user_B|user|session=sess_bob_5e3d|Authorization:Bearer tok_bob_8e4f|X-CSRF-Token|csrf_bob_0c2f",
            "--identity", "admin|admin|session=sess_admin_0|Authorization:Bearer tok_admin_root|X-CSRF-Token|csrf_admin_1",
            "--har", f"user_A:{har_paths['user_A']}",
            "--har", f"user_B:{har_paths['user_B']}",
            "--har", f"admin:{har_paths['admin']}",
            "--har", f"anon:{har_paths['anon']}",
            "--report-format", "json",
            "--report-dir", str(report_dir),
            "--rps", "50",
            "--i-am-authorized",
            "--redact",
        ])
        assert result.exit_code == 0, result.output

        j = json.loads((report_dir / "adect-report.json").read_text())
        # The curl commands should not contain raw tokens
        for cf in j["confirmed_findings"]:
            if cf.get("curl"):
                assert "tok_alice_7f3a" not in cf["curl"]
                assert "tok_bob_8e4f" not in cf["curl"]
