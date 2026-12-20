#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Baut das lokale DEB-Paket für linux-ipsec-mfa 0.1 Alpha."""

import argparse
import math
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

PACKAGE_NAME = "linux-ipsec-mfa"
PACKAGE_VERSION = "0.1.0~alpha1"
ARCHITECTURE = "all"
DEB_FILENAME = f"{PACKAGE_NAME}_{PACKAGE_VERSION}_{ARCHITECTURE}.deb"
APP_ID = "de.linux_ipsec_mfa.Client"
DEPENDS = (
    "python3 (>= 3.12)",
    "python3-gi",
    "gir1.2-gtk-4.0",
    "gir1.2-adw-1",
    "gir1.2-secret-1",
    "gnome-keyring | keepassxc | kwalletmanager",
)
LAUNCHER_SOURCE = (
    "#!/usr/bin/python3\n"
    "# SPDX-License-Identifier: GPL-2.0-or-later\n"
    "import sys\n\n"
    'sys.path.insert(0, "/usr/lib/linux-ipsec-mfa")\n'
    "from linux_ipsec_mfa.ui.app import main\n\n"
    "raise SystemExit(main())\n"
)


def _copy_file(src: Path, dst: Path, mode: int = 0o644) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    os.chmod(dst, mode)


def _copy_python_package(repo_root: Path, stage_root: Path) -> None:
    pkg_src = repo_root / "linux_ipsec_mfa"
    pkg_dst = stage_root / "usr" / "lib" / PACKAGE_NAME / "linux_ipsec_mfa"
    for source in sorted(pkg_src.rglob("*.py")):
        if "__pycache__" in source.parts:
            continue
        relative = source.relative_to(pkg_src)
        _copy_file(source, pkg_dst / relative, mode=0o644)


def _stage_payload(repo_root: Path, stage_root: Path) -> None:
    _copy_python_package(repo_root, stage_root)

    launcher = stage_root / "usr" / "bin" / PACKAGE_NAME
    launcher.parent.mkdir(parents=True, exist_ok=True)
    launcher.write_text(LAUNCHER_SOURCE, encoding="utf-8")
    os.chmod(launcher, 0o755)

    packaging = repo_root / "packaging"
    _copy_file(
        packaging / f"{APP_ID}.desktop",
        stage_root / "usr" / "share" / "applications" / f"{APP_ID}.desktop",
    )
    _copy_file(
        packaging / f"{APP_ID}.svg",
        stage_root / "usr" / "share" / "icons" / "hicolor" / "scalable" / "apps" / f"{APP_ID}.svg",
    )
    doc_dir = stage_root / "usr" / "share" / "doc" / PACKAGE_NAME
    _copy_file(packaging / "copyright", doc_dir / "copyright")
    _copy_file(repo_root / "LICENSE", doc_dir / "LICENSE")


def _installed_size_kib(stage_root: Path) -> int:
    total_kib = 1
    for path in stage_root.rglob("*"):
        if path.is_file():
            total_kib += max(1, math.ceil(path.stat().st_size / 1024))
        elif path.is_dir():
            total_kib += 1
    return total_kib


def _write_control(stage_root: Path) -> None:
    debian_dir = stage_root / "DEBIAN"
    debian_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(debian_dir, 0o755)
    control = (
        f"Package: {PACKAGE_NAME}\n"
        f"Version: {PACKAGE_VERSION}\n"
        "Section: net\n"
        "Priority: optional\n"
        f"Architecture: {ARCHITECTURE}\n"
        "Maintainer: linux-ipsec-mfa Projekt <noreply@example.org>\n"
        f"Depends: {', '.join(DEPENDS)}\n"
        "Recommends: libsecret-tools\n"
        f"Installed-Size: {_installed_size_kib(stage_root)}\n"
        "Description: Unabhaengiger IPsec-IKEv2-Client mit SMS-Code (Alpha-Simulation)\n"
        " Desktop-Anwendung fuer Ubuntu 24.04 und Linux Mint 22.\n"
        " Die Version 0.1 Alpha fuehrt ausschliesslich eine lokale Simulation aus,\n"
        " sendet keine Netzwerkanfragen und aendert keine VPN-, Routen- oder\n"
        " DNS-Einstellungen.\n"
    )
    control_path = debian_dir / "control"
    control_path.write_text(control, encoding="utf-8")
    os.chmod(control_path, 0o644)


def _normalize_dir_modes(root: Path) -> None:
    os.chmod(root, 0o755)
    for path in root.rglob("*"):
        if path.is_dir():
            os.chmod(path, 0o755)


def build_deb(repo_root: Path | None = None, output_dir: Path | None = None) -> Path:
    root = (repo_root or Path(__file__).resolve().parent.parent).resolve()
    target_dir = (output_dir or (root / "dist")).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    output_path = target_dir / DEB_FILENAME

    with tempfile.TemporaryDirectory(prefix="linux-ipsec-mfa-deb-") as tmp:
        stage_root = Path(tmp) / "pkg"
        stage_root.mkdir(mode=0o755)
        _stage_payload(root, stage_root)
        _write_control(stage_root)
        _normalize_dir_modes(stage_root)
        subprocess.run(
            ["dpkg-deb", "--root-owner-group", "--build", str(stage_root), str(output_path)],
            check=True,
        )
    return output_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Baut das lokale Alpha-DEB-Paket.")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Zielverzeichnis für das DEB-Paket (Standard: dist/).",
    )
    args = parser.parse_args()
    deb_path = build_deb(output_dir=args.output_dir)
    print(deb_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
