"""
Generate sample ADECT reports in /home/z/my-project/download/adect-sample-reports/.

Starts the benchmark Flask app on a free port, captures real HAR traffic
from each identity (user_A, user_B, admin, anon), then runs the ADECT CLI
scan end-to-end. Produces:
    adect-report.json  — machine-readable
    adect-report.md    — human-readable
    adect-report.html  — formatted

Run:
    python scripts/generate_sample_reports.py
"""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_for(port: int, timeout: float = 10.0) -> None:
    import httpx
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        try:
            r = httpx.get(f"http://127.0.0.1:{port}/api/products/1", timeout=1.0)
            if r.status_code in (200, 401, 403):
                return
        except Exception:
            time.sleep(0.1)
    raise RuntimeError(f"Server on port {port} did not start")


def _paths_for(label: str) -> list[str]:
    """The paths each identity legitimately browses — matches benchmark/scoring.py."""
    return {
        "user_A": [
            "/api/orders/1001", "/api/orders/1002",
            "/api/documents/a1b2c3d4-1111-2222-3333-444455556666",
            "/api/messages", "/api/profile", "/api/me", "/api/products/1",
            "/orgs/tenant_A/projects/p-aaa-1",
            "/orgs/tenant_A/projects/p-aaa-1/secrets",
            "/orgs/tenant_A/credentials/cred-aa-1",
        ],
        "user_B": [
            "/api/orders/2001", "/api/orders/2002",
            "/api/documents/b2c3d4e5-aaaa-bbbb-cccc-ddddeeeeffff",
            "/api/messages", "/api/profile", "/api/me", "/api/products/1",
            "/orgs/tenant_A/projects/p-aaa-2",
        ],
        "admin": [
            "/api/admin/logs", "/api/admin/users",
            "/admin/accounts/1001", "/admin/accounts/2002", "/admin/accounts/3003",
            "/admin/accounts",
            "/api/me", "/api/products/1",
        ],
        "anon": ["/api/products/1", "/api/products/2"],
    }[label]


def _identity_spec(label: str) -> str:
    """Build the | -delimited identity spec for a benchmark identity."""
    from benchmark.app import IDENTITIES, csrf_for
    ident = IDENTITIES[label]
    cookies = f"session={ident['session']}"
    headers = f"Authorization:Bearer {ident['token']}"
    csrf_header = "X-CSRF-Token"
    csrf_value = csrf_for(label)
    spec = f"{label}|{ 'admin' if label == 'admin' else 'user' }|{cookies}|{headers}|{csrf_header}|{csrf_value}"
    if label == "admin":
        spec += "|admin_tier=admin"
    return spec


def main() -> int:
    port = _free_port()
    print(f"Starting benchmark app on port {port}...")
    proc = subprocess.Popen(
        [sys.executable, "-c",
         f"import sys; sys.path.insert(0, {str(ROOT)!r}); "
         f"from benchmark.app import app; app.run(host='127.0.0.1', port={port}, debug=False, use_reloader=False)"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        _wait_for(port)
        base = f"http://127.0.0.1:{port}"
        print(f"✓ Benchmark running at {base}")

        # Generate HARs from real traffic
        import httpx
        from benchmark.app import IDENTITIES, auth_bundle_for, csrf_for
        har_dir = ROOT / "benchmark" / "hars_live"
        har_dir.mkdir(parents=True, exist_ok=True)
        har_paths: dict[str, str] = {}

        with httpx.Client(base_url=base) as client:
            for label in ("user_A", "user_B", "admin", "anon"):
                cookies, headers = auth_bundle_for(label)
                h = dict(headers)
                if cookies:
                    h["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
                if label != "anon":
                    h["X-CSRF-Token"] = csrf_for(label)

                har_entries = []
                for path in _paths_for(label):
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
                                "creator": {"name": "ADECT sample report generator", "version": "1.0"},
                                "entries": har_entries}}
                p = har_dir / f"{label}.har"
                p.write_text(json.dumps(har))
                har_paths[label] = str(p)
                print(f"  Generated {label}.har ({len(har_entries)} entries)")

        # Run the CLI scan with the | -delimited identity specs (NEW format)
        from click.testing import CliRunner
        from adect.cli import main as cli_main

        out_dir = Path("/home/z/my-project/download/adect-sample-reports")
        out_dir.mkdir(parents=True, exist_ok=True)

        runner = CliRunner()
        print(f"\nRunning ADECT scan → {out_dir}")
        result = runner.invoke(cli_main, [
            "scan",
            "--target", base,
            "--scope", "127.0.0.1:/",
            "--identity", _identity_spec("user_A"),
            "--identity", _identity_spec("user_B"),
            "--identity", _identity_spec("admin"),
            "--har", f"user_A:{har_paths['user_A']}",
            "--har", f"user_B:{har_paths['user_B']}",
            "--har", f"admin:{har_paths['admin']}",
            "--har", f"anon:{har_paths['anon']}",
            "--report-format", "json,markdown,html",
            "--report-dir", str(out_dir),
            "--rps", "50",
            "--i-am-authorized",
        ])

        print(result.output)
        if result.exit_code != 0:
            print(f"ERROR: exit code {result.exit_code}")
            if result.exception:
                import traceback
                traceback.print_exception(type(result.exception), result.exception, result.exception.__traceback__)
            return 1

        print(f"\n✓ Reports written to {out_dir}")
        for f in sorted(out_dir.iterdir()):
            print(f"  {f.name}  ({f.stat().st_size:,} bytes)")

        return 0

    finally:
        proc.terminate()
        proc.wait(timeout=5)


if __name__ == "__main__":
    sys.exit(main())
