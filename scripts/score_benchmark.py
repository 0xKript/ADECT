"""
ADECT — Benchmark scoring script (thin wrapper around `adect score`).

This script is kept for backward compatibility. It delegates to the same
scoring pipeline used by the `adect score` CLI command (benchmark/scoring.py),
which is the canonical scorer and is kept up-to-date with the latest
ground-truth registry and all six test classes.

Run:
    python scripts/score_benchmark.py
    # or equivalently:
    adect score
"""

from __future__ import annotations

import sys
from pathlib import Path

# Add project root to path
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Re-export the canonical scorer so this script remains a drop-in.
from benchmark.scoring import run_pipeline, score, main  # noqa: F401,E402


if __name__ == "__main__":
    sys.exit(main())
