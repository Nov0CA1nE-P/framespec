#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "=== [1/6] Unit tests ==="
python3 -m unittest discover -s tests

echo "=== [2/6] External oracle verification (pyubx2 + cantools) ==="
uv run --no-project --with cantools --with pyubx2 python3 tests/verify_against_oracles.py

echo "=== [3/6] Rebuild portable .pyz and wheel ==="
python3 src/build_portable.py
rm -f output/dist/*.whl
uv build --wheel --out-dir output/dist --quiet

echo "=== [4/6] Check .pyz matches src/framespec/** ==="
python3 - <<'PY'
import pathlib, zipfile
root = pathlib.Path(".")
src = root / "src" / "framespec"
pyz = root / "output" / "dist" / "framespec.pyz"
with zipfile.ZipFile(pyz) as zf:
    znames = {n for n in zf.namelist() if n.startswith("framespec/") and not n.endswith("/")}
    sfiles = {
        "framespec/" + p.relative_to(src).as_posix()
        for p in src.rglob("*")
        if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc" and p.name != ".DS_Store"
    }
    missing = sfiles - znames
    extra = znames - sfiles
    assert not missing and not extra, f"Mismatch missing={missing} extra={extra}"
    for rel in sorted(sfiles):
        assert zf.read(rel) == (root / "src" / rel).read_bytes(), f"Stale file in pyz: {rel}"
print(f"[OK] pyz matches src/framespec ({len(sfiles)} files byte-for-byte)")
PY

echo "=== [5/6] HTML JS syntax (node --check) ==="
python3 - <<'PY'
import os, pathlib, re, subprocess, tempfile
candidates = [
    pathlib.Path("src/framespec/webui/index.html"),
    pathlib.Path("output/landing-page/index.html"),
    *sorted(pathlib.Path("output").glob("demo_*.html")),
    *sorted(pathlib.Path("docs").glob("*.html")),
]
checked = 0
for hp in candidates:
    if not hp.is_file():
        continue
    s = hp.read_text(encoding="utf-8")
    for js in re.findall(r"<script[^>]*>(.*?)</script>", s, re.S):
        if js.strip():
            with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as f:
                f.write(js); p = f.name
            try:
                subprocess.run(["node", "--check", p], check=True)
            finally:
                os.unlink(p)
    checked += 1
    print(f"[OK] {hp.as_posix()}")
assert checked >= 2, f"Expected >=2 HTML files checked, got {checked}"
PY

echo "=== [6/6] Leak check: no private seed in src or dist artifacts ==="
python3 - <<'PY'
import json, pathlib, zipfile

needles = ["000102030405", "9f86d081884c"]
sec_file = pathlib.Path(".secrets/production_ed25519_key.json")
if sec_file.is_file():
    sec = json.loads(sec_file.read_text(encoding="utf-8"))
    seed_hex = str(sec.get("private_seed_hex", "")).strip()
    if len(seed_hex) >= 16:
        needles.append(seed_hex[:16])

def check_bytes(label: str, raw: bytes) -> int:
    text = raw.decode("utf-8", errors="ignore").lower()
    hits = 0
    for nd in needles:
        c = text.count(nd.lower())
        if c:
            print(f"[LEAK] {label}: matched forbidden seed marker ({c}x)")
            hits += c
    return hits

total_hits = 0
for p in sorted(pathlib.Path("src").rglob("*")):
    if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc":
        total_hits += check_bytes(str(p), p.read_bytes())

for zpath in [pathlib.Path("output/dist/framespec.pyz")] + sorted(pathlib.Path("output/dist").glob("*.whl")):
    with zipfile.ZipFile(zpath) as zf:
        for name in zf.namelist():
            if not name.endswith("/"):
                total_hits += check_bytes(f"{zpath.name}:{name}", zf.read(name))

print(f"seed_leak_hits={total_hits} (markers_checked={len(needles)})")
assert total_hits == 0, f"Detected {total_hits} private seed hit(s)!"
PY
echo "[ALL CHECKS PASSED]"
