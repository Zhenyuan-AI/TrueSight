#!/usr/bin/env python3
"""Build a clean, reproducible TrueSight release tarball and SHA-256 checksum."""
from __future__ import annotations

import hashlib
import json
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = ROOT / "release_manifest.json"
DIST_DIR = ROOT / "dist"

EXCLUDED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "data",
    "dist",
    "build",
    ".pytest_cache",
}
EXCLUDED_FILES = {
    ".env",
    ".mcp_token",
    "settings.yml",
}
EXCLUDED_SUFFIXES = (".pyc", ".pyo", ".db", ".db-shm", ".db-wal", ".tar.gz", ".sha256")


def should_include(rel: Path) -> bool:
    for part in rel.parts:
        if part in EXCLUDED_DIRS or part.endswith(".egg-info"):
            return False
    if rel.name in EXCLUDED_FILES:
        return False
    if rel.name.endswith(EXCLUDED_SUFFIXES):
        return False
    return True


def build_release() -> tuple[Path, str, int]:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    version = str(manifest["version"]).strip()
    prefix = f"truesight-v{version}"
    archive_name = f"{prefix}.tar.gz"
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    archive_path = DIST_DIR / archive_name

    files = sorted(
        p for p in ROOT.rglob("*") if p.is_file() and should_include(p.relative_to(ROOT))
    )

    with tarfile.open(archive_path, "w:gz", format=tarfile.PAX_FORMAT) as tf:
        for fp in files:
            rel = fp.relative_to(ROOT).as_posix()
            info = tf.gettarinfo(str(fp), arcname=f"{prefix}/{rel}")
            info.uid = 0
            info.gid = 0
            info.uname = "root"
            info.gname = "root"
            with fp.open("rb") as fobj:
                tf.addfile(info, fobj)

    sha = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    sha_path = DIST_DIR / f"{archive_name}.sha256"
    sha_path.write_text(f"{sha}  {archive_name}\n", encoding="utf-8")
    return archive_path, sha, len(files)


def main() -> None:
    archive_path, sha, count = build_release()
    print(f"ARCHIVE: {archive_path}")
    print(f"FILES:   {count}")
    print(f"SIZE:    {archive_path.stat().st_size} bytes")
    print(f"SHA256:  {sha}")


if __name__ == "__main__":
    main()
