#!/usr/bin/env python3
"""Build a standalone zero-install executable zipapp: output/dist/framespec.pyz."""

from pathlib import Path
import shutil
import tempfile
import zipapp

ROOT = Path(__file__).resolve().parents[1]
SRC_PKG = ROOT / "src" / "framespec"
OUT_PYZ = ROOT / "output" / "dist" / "framespec.pyz"


def build() -> Path:
    OUT_PYZ.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="fs-pyz-") as td:
        stage = Path(td) / "app"
        shutil.copytree(
            SRC_PKG,
            stage / "framespec",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".DS_Store"),
        )
        # Write explicit __main__.py so non-zero exit codes (e.g., CI FAIL=1) propagate cleanly!
        (stage / "__main__.py").write_text(
            "import sys\nfrom framespec.__main__ import main\nraise SystemExit(main())\n",
            encoding="utf-8",
        )
        zipapp.create_archive(
            stage,
            target=OUT_PYZ,
            interpreter="/usr/bin/env python3",
            compressed=True,
        )
    print(f"[OK] Built portable zipapp: {OUT_PYZ} ({OUT_PYZ.stat().st_size:,} bytes)")
    return OUT_PYZ


if __name__ == "__main__":
    build()
