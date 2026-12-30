#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Baut das lokale DEB-Paket für linux-ipsec-mfa 0.2 (inklusive nativem XFRM-Worker)."""

import argparse
import math
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

PACKAGE_NAME = "linux-ipsec-mfa"
PACKAGE_VERSION = "0.4.0"
ARCHITECTURE = "amd64"
DEB_FILENAME = f"{PACKAGE_NAME}_{PACKAGE_VERSION}_{ARCHITECTURE}.deb"
APP_ID = "de.linux_ipsec_mfa.Client"
SERVICE_NAME = "linux-ipsec-mfa-helper.service"
DEPENDS = (
    "python3 (>= 3.12)",
    "python3-gi",
    "gir1.2-gtk-4.0",
    "gir1.2-adw-1",
    "gir1.2-secret-1",
    "gnome-keyring | keepassxc | kwalletmanager",
    "iproute2",
    "systemd-resolved",
    "polkitd | policykit-1",
    "libssl3t64 | libssl3",
)
LAUNCHER_SOURCE = (
    "#!/usr/bin/python3\n"
    "# SPDX-License-Identifier: GPL-2.0-or-later\n"
    "import sys\n\n"
    'sys.path.insert(0, "/usr/lib/linux-ipsec-mfa")\n'
    "from linux_ipsec_mfa.ui.app import main\n\n"
    "raise SystemExit(main())\n"
)
HELPER_SOURCE = (
    "#!/usr/bin/python3\n"
    "# SPDX-License-Identifier: GPL-2.0-or-later\n"
    "import sys\n\n"
    'sys.path.insert(0, "/usr/lib/linux-ipsec-mfa")\n'
    "from linux_ipsec_mfa.vpn.helper import main\n\n"
    "raise SystemExit(main())\n"
)
POSTINST_SCRIPT = (
    "#!/bin/sh\n"
    "set -e\n"
    'if [ "$1" = "configure" ] && [ -d /run/systemd/system ]; then\n'
    "    systemctl daemon-reload\n"
    f"    systemctl enable {SERVICE_NAME}\n"
    f"    systemctl restart {SERVICE_NAME}\n"
    "fi\n"
)
PRERM_SCRIPT = (
    "#!/bin/sh\n"
    "set -e\n"
    'if [ "$1" = "remove" ] || [ "$1" = "deconfigure" ]; then\n'
    "    if [ -d /run/systemd/system ]; then\n"
    f"        systemctl stop {SERVICE_NAME} >/dev/null 2>&1 || true\n"
    f"        systemctl disable {SERVICE_NAME} >/dev/null 2>&1 || true\n"
    "    fi\n"
    "fi\n"
)
POSTRM_SCRIPT = (
    "#!/bin/sh\n"
    "set -e\n"
    'if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then\n'
    "    if [ -d /run/systemd/system ]; then\n"
    "        systemctl daemon-reload >/dev/null 2>&1 || true\n"
    "    fi\n"
    "fi\n"
)


def _copy_file(src: Path, dst: Path, mode: int = 0o644) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    os.chmod(dst, mode)


def _write_script(dst: Path, content: str, mode: int = 0o755) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(content, encoding="utf-8")
    os.chmod(dst, mode)


def _copy_python_package(repo_root: Path, stage_root: Path) -> None:
    pkg_src = repo_root / "linux_ipsec_mfa"
    pkg_dst = stage_root / "usr" / "lib" / PACKAGE_NAME / "linux_ipsec_mfa"
    for source in sorted(pkg_src.rglob("*.py")):
        if "__pycache__" in source.parts:
            continue
        _copy_file(source, pkg_dst / source.relative_to(pkg_src), mode=0o644)
    for name in ("ArchivoExpanded-ExtraBold.ttf", "OFL.txt"):
        _copy_file(pkg_src / "ui" / "fonts" / name, pkg_dst / "ui" / "fonts" / name, mode=0o644)


def _stage_payload(repo_root: Path, stage_root: Path, worker_path: Path) -> None:
    if not worker_path.is_file():
        raise FileNotFoundError(
            f"Nativer Worker fehlt ({worker_path}). Zuerst ./scripts/build_worker.sh ausführen."
        )
    _copy_python_package(repo_root, stage_root)

    lib_dir = stage_root / "usr" / "lib" / PACKAGE_NAME
    _copy_file(worker_path, lib_dir / "linux-ipsec-mfa-worker", mode=0o755)
    _write_script(lib_dir / "linux-ipsec-mfa-helper", HELPER_SOURCE)
    _write_script(stage_root / "usr" / "bin" / PACKAGE_NAME, LAUNCHER_SOURCE)

    packaging = repo_root / "packaging"
    _copy_file(
        packaging / SERVICE_NAME,
        stage_root / "lib" / "systemd" / "system" / SERVICE_NAME,
    )
    _copy_file(
        packaging / "de.linux_ipsec_mfa.policy",
        stage_root / "usr" / "share" / "polkit-1" / "actions" / "de.linux_ipsec_mfa.policy",
    )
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


def _write_debian_meta(stage_root: Path) -> None:
    debian_dir = stage_root / "DEBIAN"
    debian_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(debian_dir, 0o755)
    control = (
        f"Package: {PACKAGE_NAME}\n"
        f"Version: {PACKAGE_VERSION}\n"
        "Section: net\n"
        "Priority: optional\n"
        f"Architecture: {ARCHITECTURE}\n"
        "Maintainer: linux-ipsec-mfa Projekt <356555467+qftm-de@users.noreply.github.com>\n"
        f"Depends: {', '.join(DEPENDS)}\n"
        "Recommends: libsecret-tools\n"
        f"Installed-Size: {_installed_size_kib(stage_root)}\n"
        "Description: Unabhaengiger IPsec-IKEv2-Client mit SMS-Code\n"
        " Desktop-Anwendung fuer Ubuntu 24.04 und Linux Mint 22 mit GTK 4,\n"
        " libadwaita, Systemschluesselbund und getrenntem XFRM-VPN-Hilfsdienst.\n"
    )
    _write_script(debian_dir / "control", control, mode=0o644)
    _write_script(debian_dir / "postinst", POSTINST_SCRIPT, mode=0o755)
    _write_script(debian_dir / "prerm", PRERM_SCRIPT, mode=0o755)
    _write_script(debian_dir / "postrm", POSTRM_SCRIPT, mode=0o755)


def _normalize_dir_modes(root: Path) -> None:
    os.chmod(root, 0o755)
    for path in root.rglob("*"):
        if path.is_dir():
            os.chmod(path, 0o755)


def build_deb(
    repo_root: Path | None = None,
    output_dir: Path | None = None,
    worker_path: Path | None = None,
) -> Path:
    root = (repo_root or Path(__file__).resolve().parent.parent).resolve()
    target_dir = (output_dir or (root / "dist")).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    worker = (worker_path or (root / "build" / "worker" / "linux-ipsec-mfa-worker")).resolve()
    output_path = target_dir / DEB_FILENAME

    with tempfile.TemporaryDirectory(prefix="linux-ipsec-mfa-deb-") as tmp:
        stage_root = Path(tmp) / "pkg"
        stage_root.mkdir(mode=0o755)
        _stage_payload(root, stage_root, worker)
        _write_debian_meta(stage_root)
        _normalize_dir_modes(stage_root)
        subprocess.run(
            ["dpkg-deb", "--root-owner-group", "--build", str(stage_root), str(output_path)],
            check=True,
        )
    return output_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Baut das lokale 0.2-DEB-Paket.")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Zielverzeichnis für das DEB-Paket (Standard: dist/).",
    )
    parser.add_argument(
        "--worker",
        type=Path,
        default=None,
        help="Pfad zum nativen VPN-Worker (Standard: build/worker/linux-ipsec-mfa-worker).",
    )
    args = parser.parse_args()
    deb_path = build_deb(output_dir=args.output_dir, worker_path=args.worker)
    print(deb_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
