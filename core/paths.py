"""Central output paths — engagement data lives OUTSIDE the Omnitrix repo
so the tool stays clean for public distribution.

Override via the OMNITRIX_OUT environment variable.
"""
from __future__ import annotations

import os
from pathlib import Path

OUT_ROOT: Path = Path(os.environ.get("OMNITRIX_OUT", Path.home() / "out"))
EVIDENCE_ROOT: Path = OUT_ROOT / "evidence"
