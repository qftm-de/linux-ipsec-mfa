# SPDX-License-Identifier: GPL-2.0-or-later
import os
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from linux_ipsec_mfa import __version__
from scripts.build_deb import DEB_FILENAME, PACKAGE_VERSION, SERVICE_NAME, build_deb
from scripts.build_source_bundle import SOURCE_FILENAME, build_source_bundle

REPO_ROOT = Path(__file__).resolve().parent.parent
DESKTOP_FILE = REPO_ROOT / "packaging" / "de.linux_ipsec_mfa.Client.desktop"
ICON_FILE = REPO_ROOT / "packaging" / "de.linux_ipsec_mfa.Client.svg"
POLICY_FILE = REPO_ROOT / "packaging" / "de.linux_ipsec_mfa.policy"
SERVICE_FILE = REPO_ROOT / "packaging" / SERVICE_NAME


def _dummy_worker(tmp_path: Path) -> Path:
    worker = tmp_path / "linux-ipsec-mfa-worker"
    worker.write_bytes(b"#!/bin/sh\nexit 0\n")
    worker.chmod(0o755)
    return worker


def test_desktop_entry_policy_and_service_are_valid() -> None:
    text = DESKTOP_FILE.read_text(encoding="utf-8")
    assert "SPDX-License-Identifier: GPL-2.0-or-later" in text
    assert "Exec=/usr/bin/linux-ipsec-mfa" in text
    assert "Categories=Network;" in text
    if shutil.which("desktop-file-validate"):
        result = subprocess.run(
            ["desktop-file-validate", str(DESKTOP_FILE)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, result.stdout + result.stderr

    policy = ET.fromstring(POLICY_FILE.read_text(encoding="utf-8"))
    action = policy.find("./action")
    assert action is not None and action.attrib["id"] == "de.linux-ipsec-mfa.manage"
    assert policy.findtext("./action/defaults/allow_any") == "no"
    assert policy.findtext("./action/defaults/allow_inactive") == "no"
    assert policy.findtext("./action/defaults/allow_active") == "yes"

    service = SERVICE_FILE.read_text(encoding="utf-8")
    assert "ExecStart=/usr/lib/linux-ipsec-mfa/linux-ipsec-mfa-helper" in service
    assert "NoNewPrivileges=yes" in service
    assert "ProtectSystem=strict" in service
    assert "RuntimeDirectoryPreserve=restart" in service


def test_svg_icon_is_valid_and_independent() -> None:
    raw = ICON_FILE.read_text(encoding="utf-8")
    root = ET.fromstring(raw)
    assert root.tag.endswith("svg")
    lowered = raw.lower()
    for forbidden in ("fortinet", "fortigate", "forticlient", "envia"):
        assert forbidden not in lowered


def test_package_version_matches_app_version() -> None:
    assert __version__ == PACKAGE_VERSION


def test_build_deb_declares_required_metadata_and_scripts(tmp_path: Path) -> None:
    if not shutil.which("dpkg-deb"):
        pytest.skip("dpkg-deb nicht verfügbar.")

    deb_path = build_deb(output_dir=tmp_path, worker_path=_dummy_worker(tmp_path))
    assert deb_path == tmp_path / DEB_FILENAME
    assert deb_path.is_file()

    def field(name: str) -> str:
        return subprocess.check_output(
            ["dpkg-deb", "--field", str(deb_path), name],
            text=True,
        ).strip()

    assert field("Package") == "linux-ipsec-mfa"
    assert field("Version") == PACKAGE_VERSION
    assert field("Architecture") == "amd64"
    depends = field("Depends")
    for dep in (
        "python3 (>= 3.12)",
        "python3-gi",
        "gir1.2-gtk-4.0",
        "gir1.2-adw-1",
        "gir1.2-secret-1",
        "iproute2",
        "systemd-resolved",
        "polkitd | policykit-1",
        "libssl3t64 | libssl3",
    ):
        assert dep in depends
    assert "systemd-resolved | systemd" not in depends

    ctrl_dir = tmp_path / "control"
    subprocess.run(["dpkg-deb", "--control", str(deb_path), str(ctrl_dir)], check=True)
    assert sorted(p.name for p in ctrl_dir.iterdir()) == ["control", "postinst", "postrm", "prerm"]
    for script_name in ("postinst", "prerm", "postrm"):
        body = (ctrl_dir / script_name).read_text(encoding="utf-8")
        assert "strongswan" not in body
        if script_name != "postrm":
            assert SERVICE_NAME in body


def test_build_deb_enforces_clean_modes_even_under_strict_umask(tmp_path: Path) -> None:
    if not shutil.which("dpkg-deb"):
        pytest.skip("dpkg-deb nicht verfügbar.")

    old_umask = os.umask(0o077)
    try:
        deb_path = build_deb(output_dir=tmp_path, worker_path=_dummy_worker(tmp_path))
    finally:
        os.umask(old_umask)

    contents = subprocess.check_output(["dpkg-deb", "--contents", str(deb_path)], text=True)
    lines = {line.split()[-1]: line for line in contents.splitlines()}
    assert lines["./"].startswith("drwxr-xr-x root/root")
    assert lines["./usr/bin/linux-ipsec-mfa"].startswith("-rwxr-xr-x root/root")
    assert lines["./usr/lib/linux-ipsec-mfa/linux-ipsec-mfa-helper"].startswith(
        "-rwxr-xr-x root/root"
    )
    assert lines["./usr/lib/linux-ipsec-mfa/linux-ipsec-mfa-worker"].startswith(
        "-rwxr-xr-x root/root"
    )
    for expected in (
        f"./lib/systemd/system/{SERVICE_NAME}",
        "./usr/share/polkit-1/actions/de.linux_ipsec_mfa.policy",
        "./usr/share/applications/de.linux_ipsec_mfa.Client.desktop",
        "./usr/share/icons/hicolor/scalable/apps/de.linux_ipsec_mfa.Client.svg",
        "./usr/share/doc/linux-ipsec-mfa/copyright",
        "./usr/share/doc/linux-ipsec-mfa/LICENSE",
        "./usr/lib/linux-ipsec-mfa/linux_ipsec_mfa/vpn/helper.py",
        "./usr/lib/linux-ipsec-mfa/linux_ipsec_mfa/ui/fonts/ArchivoExpanded-ExtraBold.ttf",
        "./usr/lib/linux-ipsec-mfa/linux_ipsec_mfa/ui/fonts/OFL.txt",
    ):
        assert expected in lines
    assert "__pycache__" not in contents
    assert ".pyc" not in contents
    assert "./etc/" not in contents


def test_extracted_deb_launcher_executes_packaged_code_only(tmp_path: Path) -> None:
    if not shutil.which("dpkg-deb"):
        pytest.skip("dpkg-deb nicht verfügbar.")

    deb_path = build_deb(output_dir=tmp_path, worker_path=_dummy_worker(tmp_path))
    extract_dir = tmp_path / "root"
    subprocess.run(["dpkg-deb", "-x", str(deb_path), str(extract_dir)], check=True)

    launcher = extract_dir / "usr" / "bin" / "linux-ipsec-mfa"
    packaged_lib = extract_dir / "usr" / "lib" / "linux-ipsec-mfa"
    launcher_text = launcher.read_text(encoding="utf-8")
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


def test_build_source_bundle_verifies_upstream_hashes_and_packages_sources(tmp_path: Path) -> None:
    import hashlib
    import tarfile

    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    sample = cache_dir / "upstream.tar.bz2"
    sample.write_bytes(b"gplv2-upstream-source")
    good_hash = hashlib.sha256(sample.read_bytes()).hexdigest()

    with pytest.raises(ValueError, match="SHA256"):
        build_source_bundle(
            repo_root=REPO_ROOT,
            output_dir=tmp_path / "out",
            cache_dir=cache_dir,
            expected_upstream=(("upstream.tar.bz2", "0" * 64),),
        )

    bundle = build_source_bundle(
        repo_root=REPO_ROOT,
        output_dir=tmp_path / "out",
        cache_dir=cache_dir,
        expected_upstream=(("upstream.tar.bz2", good_hash),),
    )
    assert bundle == tmp_path / "out" / SOURCE_FILENAME
    with tarfile.open(bundle, "r:gz") as archive:
        members = archive.getmembers()
        names = {member.name for member in members}
    assert f"linux-ipsec-mfa-{PACKAGE_VERSION}/LICENSE" in names
    assert f"linux-ipsec-mfa-{PACKAGE_VERSION}/lab/strongswan.patch" in names
    assert f"linux-ipsec-mfa-{PACKAGE_VERSION}/upstream/strongswan/upstream.tar.bz2" in names
    assert all(m.uid == 0 and m.gid == 0 and m.uname == "root" for m in members)

    cli = subprocess.run(
        ["python3", str(REPO_ROOT / "scripts" / "build_source_bundle.py"), "--help"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert cli.returncode == 0, cli.stderr
