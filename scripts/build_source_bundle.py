#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Erzeugt das vollständige GPLv2-Quellpaket passend zum 0.2-Binär-DEB."""

import argparse
import hashlib
import os
import subprocess
import tarfile
import tempfile
from pathlib import Path

try:
    from scripts.build_deb import PACKAGE_NAME, PACKAGE_VERSION
except ModuleNotFoundError:
    from build_deb import PACKAGE_NAME, PACKAGE_VERSION

SOURCE_FILENAME = f"{PACKAGE_NAME}_{PACKAGE_VERSION}_source.tar.gz"
STRONGSWAN_FILES: tuple[tuple[str, str], ...] = (
    (
        "strongswan_5.9.13.orig.tar.bz2",
        "56e30effb578fd9426d8457e3b76c8c3728cd8a5589594b55649b2719308ba55",
    ),
    (
        "strongswan_5.9.13-2ubuntu4.24.04.5.debian.tar.xz",
        "496779cc9d04c9ba45c8c5f2bfc67abaac70ac1309e9257206a9903d145b9dfe",
    ),
    (
        "strongswan_5.9.13-2ubuntu4.24.04.5.dsc",
        "647257ed3397015e53c7a935fd187b8076db69497983a67ffd616f954cf2d0de",
    ),
)


def default_cache_dir() -> Path:
    raw = os.environ.get("XDG_CACHE_HOME", "")
    if raw and Path(raw).is_absolute():
        return Path(raw) / PACKAGE_NAME
    return Path.home() / ".cache" / PACKAGE_NAME


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _verify_upstream_files(
    cache_dir: Path, expected: tuple[tuple[str, str], ...]
) -> list[tuple[Path, str]]:
    verified: list[tuple[Path, str]] = []
    for filename, expected_hash in expected:
        src = cache_dir / filename
        if not src.is_file():
            raise FileNotFoundError(
                f"Upstream-Quelldatei fehlt ({src}). Zuerst ./scripts/build_worker.sh ausführen."
            )
        actual = _sha256_file(src)
        if actual != expected_hash:
            raise ValueError(f"SHA256-Abweichung für {filename}: erwartet {expected_hash}.")
        verified.append((src, filename))
    return verified


def _tracked_repo_files(repo_root: Path) -> list[Path]:
    raw = subprocess.check_output(
        ["git", "-C", str(repo_root), "ls-files", "-z"],
        text=False,
    )
    return [Path(item.decode("utf-8")) for item in raw.split(b"\x00") if item]


def _normalize_tarinfo(info: tarfile.TarInfo) -> tarfile.TarInfo:
    info.uid = 0
    info.gid = 0
    info.uname = "root"
    info.gname = "root"
    return info


def build_source_bundle(
    repo_root: Path | None = None,
    output_dir: Path | None = None,
    cache_dir: Path | None = None,
    expected_upstream: tuple[tuple[str, str], ...] = STRONGSWAN_FILES,
) -> Path:
    root = (repo_root or Path(__file__).resolve().parent.parent).resolve()
    target_dir = (output_dir or (root / "dist")).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    upstream_dir = (cache_dir or default_cache_dir()).resolve()
    verified_upstream = _verify_upstream_files(upstream_dir, expected_upstream)

    prefix = f"{PACKAGE_NAME}-{PACKAGE_VERSION}"
    output_path = target_dir / SOURCE_FILENAME
    tracked = _tracked_repo_files(root)

    with tempfile.NamedTemporaryFile(
        dir=target_dir, prefix=".source-", suffix=".tar.gz", delete=False
    ) as tmp:
        tmp_path = Path(tmp.name)
    try:
        with tarfile.open(tmp_path, "w:gz") as archive:
            for rel in tracked:
                src = root / rel
                if src.is_file():
                    archive.add(
                        src,
                        arcname=f"{prefix}/{rel.as_posix()}",
                        recursive=False,
                        filter=_normalize_tarinfo,
                    )
            for src, filename in verified_upstream:
                archive.add(
                    src,
                    arcname=f"{prefix}/upstream/strongswan/{filename}",
                    recursive=False,
                    filter=_normalize_tarinfo,
                )
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, output_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return output_path


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Baut das GPLv2-Quellpaket zu {PACKAGE_VERSION}.")
    parser.add_argument("--output-dir", type=Path, default=None, help="Zielverzeichnis (dist/).")
    parser.add_argument("--cache-dir", type=Path, default=None, help="Upstream-Cache-Verzeichnis.")
    args = parser.parse_args()
    bundle = build_source_bundle(output_dir=args.output_dir, cache_dir=args.cache_dir)
    print(bundle)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
