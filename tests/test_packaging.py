# SPDX-License-Identifier: GPL-2.0-or-later
import os
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from scripts.build_deb import DEB_FILENAME, build_deb

REPO_ROOT = Path(__file__).resolve().parent.parent
DESKTOP_FILE = REPO_ROOT / "packaging" / "de.linux_ipsec_mfa.Client.desktop"
ICON_FILE = REPO_ROOT / "packaging" / "de.linux_ipsec_mfa.Client.svg"


def test_desktop_entry_is_valid_and_in_network_category() -> None:
    text = DESKTOP_FILE.read_text(encoding="utf-8")
    assert "SPDX-License-Identifier: GPL-2.0-or-later" in text
    assert "Exec=/usr/bin/linux-ipsec-mfa" in text
    assert "Icon=de.linux_ipsec_mfa.Client" in text
    assert "Categories=Network;" in text
    if shutil.which("desktop-file-validate"):
        result = subprocess.run(
            ["desktop-file-validate", str(DESKTOP_FILE)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, result.stdout + result.stderr


def test_svg_icon_is_valid_and_independent() -> None:
    raw = ICON_FILE.read_text(encoding="utf-8")
    root = ET.fromstring(raw)
    assert root.tag.endswith("svg")
    lowered = raw.lower()
    for forbidden in ("fortinet", "fortigate", "forticlient", "envia"):
        assert forbidden not in lowered


def test_build_deb_declares_required_metadata_and_no_scripts(tmp_path: Path) -> None:
    if not shutil.which("dpkg-deb"):
        pytest.skip("dpkg-deb nicht verfügbar.")

    deb_path = build_deb(output_dir=tmp_path)
    assert deb_path == tmp_path / DEB_FILENAME
    assert deb_path.is_file()

    def field(name: str) -> str:
        return subprocess.check_output(
            ["dpkg-deb", "--field", str(deb_path), name],
            text=True,
        ).strip()

    assert field("Package") == "linux-ipsec-mfa"
    assert field("Version") == "0.1.0~alpha1"
    assert field("Architecture") == "all"
    depends = field("Depends")
    for dep in (
        "python3 (>= 3.12)",
        "python3-gi",
        "gir1.2-gtk-4.0",
        "gir1.2-adw-1",
        "gir1.2-secret-1",
        "gnome-keyring | keepassxc | kwalletmanager",
    ):
        assert dep in depends

    ctrl_dir = tmp_path / "control"
    subprocess.run(["dpkg-deb", "--control", str(deb_path), str(ctrl_dir)], check=True)
    assert sorted(p.name for p in ctrl_dir.iterdir()) == ["control"]


def test_build_deb_enforces_clean_modes_even_under_strict_umask(tmp_path: Path) -> None:
    if not shutil.which("dpkg-deb"):
        pytest.skip("dpkg-deb nicht verfügbar.")

    old_umask = os.umask(0o077)
    try:
        deb_path = build_deb(output_dir=tmp_path)
    finally:
        os.umask(old_umask)

    contents = subprocess.check_output(["dpkg-deb", "--contents", str(deb_path)], text=True)
    lines = {line.split()[-1]: line for line in contents.splitlines()}
    assert lines["./"].startswith("drwxr-xr-x root/root")
    assert lines["./usr/bin/linux-ipsec-mfa"].startswith("-rwxr-xr-x root/root")
    assert lines["./usr/share/applications/de.linux_ipsec_mfa.Client.desktop"].startswith(
        "-rw-r--r-- root/root"
    )
    for expected in (
        "./usr/share/icons/hicolor/scalable/apps/de.linux_ipsec_mfa.Client.svg",
        "./usr/share/doc/linux-ipsec-mfa/copyright",
        "./usr/share/doc/linux-ipsec-mfa/LICENSE",
        "./usr/lib/linux-ipsec-mfa/linux_ipsec_mfa/ui/app.py",
    ):
        assert expected in lines
    assert "__pycache__" not in contents
    assert ".pyc" not in contents
    assert "./etc/" not in contents


def test_extracted_deb_launcher_executes_packaged_code_only(tmp_path: Path) -> None:
    if not shutil.which("dpkg-deb"):
        pytest.skip("dpkg-deb nicht verfügbar.")

    deb_path = build_deb(output_dir=tmp_path)
    extract_dir = tmp_path / "root"
    subprocess.run(["dpkg-deb", "-x", str(deb_path), str(extract_dir)], check=True)

    launcher = extract_dir / "usr" / "bin" / "linux-ipsec-mfa"
    packaged_lib = extract_dir / "usr" / "lib" / "linux-ipsec-mfa"
    launcher_text = launcher.read_text(encoding="utf-8")
    assert launcher_text.startswith("#!/usr/bin/python3\n")
    assert "/usr/lib/linux-ipsec-mfa" in launcher_text

    # Testlauf aus isoliertem Verzeichnis mit umgebogenem Paketpfad statt Repo-Checkout.
    probe = tmp_path / "probe-launcher"
    probe.write_text(launcher_text.replace("/usr/lib/linux-ipsec-mfa", str(packaged_lib)), "utf-8")
    os.chmod(probe, 0o755)
    result = subprocess.run(
        ["/usr/bin/python3", "-I", str(probe), "--help"],
        cwd=tmp_path,
        env={"PATH": "/usr/bin"},
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "help" in result.stdout.lower() or "aufruf" in result.stdout.lower()

    origin = subprocess.check_output(
        [
            "/usr/bin/python3",
            "-I",
            "-c",
            f"import sys; sys.path.insert(0, {str(packaged_lib)!r}); "
            "import linux_ipsec_mfa; print(linux_ipsec_mfa.__file__)",
        ],
        cwd=tmp_path,
        text=True,
    ).strip()
    assert Path(origin).resolve().is_relative_to(packaged_lib.resolve())
