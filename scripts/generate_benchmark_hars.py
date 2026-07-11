"""
Generate HAR-like JSON files for each benchmark identity, by driving the
benchmark Flask app in-process and exporting the captured traffic as HAR.

Run:  python /home/z/my-project/adect/scripts/generate_benchmark_hars.py
"""

from __future__ import annotations

import sys
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from benchmark.app import app, IDENTITIES, auth_bundle_for, csrf_for


def drive(label, client):
    cookies, headers = auth_bundle_for(label)
    h = dict(headers)
    if cookies:
        h["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    if label != "anon":
        h["X-CSRF-Token"] = csrf_for(label)

    har_entries = []

    def _get(path):
        r = client.get(path, headers=h)
        har_entries.append({
            "request": {
                "method": "GET",
                "url": f"http://adect.test{path}",
                "headers": [{"name": k, "value": v} for k, v in h.items()],
                "cookies": [{"name": k, "value": v} for k, v in cookies.items()],
            },
            "response": {
                "status": r.status_code,
                "headers": [{"name": k, "value": v} for k, v in r.headers.items()],
                "content": {"text": r.text, "mimeType": r.headers.get("Content-Type", "")},
            },
        })

    if label == "user_A":
        _get("/api/orders/1001")
        _get("/api/orders/1002")
        _get("/api/documents/a1b2c3d4-1111-2222-3333-444455556666")
        _get("/api/messages")
        _get("/api/profile")
        _get("/api/me")
        _get("/api/products/1")
    elif label == "user_B":
        _get("/api/orders/2001")
        _get("/api/orders/2002")
        _get("/api/documents/b2c3d4e5-aaaa-bbbb-cccc-ddddeeeeffff")
        _get("/api/messages")
        _get("/api/profile")
        _get("/api/me")
        _get("/api/products/1")
    elif label == "admin":
        _get("/api/admin/logs")
        _get("/api/admin/users")
        _get("/api/orders/1001")
        _get("/api/orders/2001")
        _get("/api/products/1")
        _get("/api/me")
    elif label == "anon":
        _get("/api/products/1")
        _get("/api/products/2")

    return har_entries


def main():
    out_dir = ROOT / "benchmark" / "hars"
    out_dir.mkdir(parents=True, exist_ok=True)

    app.config["TESTING"] = True
    with app.test_client() as client:
        for label in ("user_A", "user_B", "admin", "anon"):
            entries = drive(label, client)
            har = {
                "log": {
                    "version": "1.2",
                    "creator": {"name": "ADECT benchmark HAR generator", "version": "1.0"},
                    "entries": entries,
                }
            }
            path = out_dir / f"{label}.har"
            path.write_text(json.dumps(har, indent=2))
            print(f"Wrote {path} ({len(entries)} entries)")


if __name__ == "__main__":
    main()
