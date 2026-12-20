# SPDX-License-Identifier: GPL-2.0-or-later
import json
import stat
from dataclasses import replace
from pathlib import Path

import pytest

from linux_ipsec_mfa.core.connection import Credentials
from linux_ipsec_mfa.storage.profile import (
    MAX_PROFILE_BYTES,
    TEST_PROFILE_ID,
    ProfileStore,
    default_config_dir,
)
from linux_ipsec_mfa.storage.secrets import KeyringError, StorageError

SAMPLE = Credentials(
    gateway="vpn.example.org",
    username="test-benutzer",
    psk="test-psk-eins",
    password="test-passwort-eins",
)
UPDATED = Credentials(
    gateway="vpn2.example.org",
    username="test-benutzer-2",
    psk=" test-psk-zwei ",
    password=" test-passwort-zwei ",
)


class FakeSecretStore:
    def __init__(self) -> None:
        self.items: dict[tuple[str, str, str], str] = {}
        self.locked = False
        self.fail_set_kind: str | None = None
        self.lock_on_set_kind: str | None = None

    def get_pair(self, profile: str, generation: str) -> tuple[str, str] | None:
        if self.locked:
            raise KeyringError("Systemschlüsselbund ist gesperrt.")
        psk = self.items.get((profile, generation, "psk"))
        password = self.items.get((profile, generation, "password"))
        if not psk or not password:
            return None
        return psk, password

    def set_pair(self, profile: str, generation: str, psk: str, password: str) -> None:
        self._set_one(profile, generation, "psk", psk)
        try:
            self._set_one(profile, generation, "password", password)
        except KeyringError:
            if not self.locked:
                self.items.pop((profile, generation, "psk"), None)
            raise

    def delete_pair(self, profile: str, generation: str) -> None:
        if self.locked:
            raise KeyringError("Systemschlüsselbund ist gesperrt.")
        self.items.pop((profile, generation, "psk"), None)
        self.items.pop((profile, generation, "password"), None)

    def _set_one(self, profile: str, generation: str, kind: str, value: str) -> None:
        if self.lock_on_set_kind == kind:
            self.locked = True
        if self.locked:
            raise KeyringError("Systemschlüsselbund ist gesperrt.")
        if self.fail_set_kind == kind:
            raise KeyringError("Schreiben im Systemschlüsselbund fehlgeschlagen.")
        self.items[(profile, generation, kind)] = value


def test_load_returns_none_when_no_profile_exists(tmp_path: Path) -> None:
    store = ProfileStore(config_dir=tmp_path, secret_store=FakeSecretStore())
    assert store.load() is None


def test_save_and_reload_after_restart(tmp_path: Path) -> None:
    secrets = FakeSecretStore()
    ProfileStore(config_dir=tmp_path, secret_store=secrets).save(SAMPLE)

    reloaded = ProfileStore(config_dir=tmp_path, secret_store=secrets).load()
    assert reloaded == SAMPLE


def test_profile_file_excludes_secrets_and_sets_private_mode(tmp_path: Path) -> None:
    secrets = FakeSecretStore()
    store = ProfileStore(config_dir=tmp_path, secret_store=secrets)
    store.save(SAMPLE)

    raw = store.path.read_text(encoding="utf-8")
    assert SAMPLE.psk not in raw
    assert SAMPLE.password not in raw
    data = json.loads(raw)
    assert data["version"] == 1
    assert data["profile"] == TEST_PROFILE_ID
    assert data["gateway"] == SAMPLE.gateway
    assert data["username"] == SAMPLE.username
    assert isinstance(data["secret_id"], str) and len(data["secret_id"]) == 32
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600


def test_update_existing_profile_preserves_secret_whitespace_and_cleans_old_generation(
    tmp_path: Path,
) -> None:
    secrets = FakeSecretStore()
    store = ProfileStore(config_dir=tmp_path, secret_store=secrets)
    store.save(SAMPLE)
    store.save(UPDATED)

    assert ProfileStore(config_dir=tmp_path, secret_store=secrets).load() == UPDATED
    assert len(secrets.items) == 2


def test_ip_gateways_are_accepted(tmp_path: Path) -> None:
    secrets = FakeSecretStore()
    store = ProfileStore(config_dir=tmp_path, secret_store=secrets)
    for gateway in ("192.0.2.1", "2001:db8::1"):
        creds = replace(SAMPLE, gateway=gateway)
        store.save(creds)
        assert store.load() == creds


def test_test_profile_is_isolated_from_real_profile(tmp_path: Path) -> None:
    secrets = FakeSecretStore()
    sim_store = ProfileStore(config_dir=tmp_path, secret_store=secrets, profile=TEST_PROFILE_ID)
    real_store = ProfileStore(config_dir=tmp_path, secret_store=secrets, profile="envia-tel")

    sim_store.save(SAMPLE)
    real_store.save(UPDATED)

    assert sim_store.path != real_store.path
    assert sim_store.load() == SAMPLE
    assert real_store.load() == UPDATED


@pytest.mark.parametrize("profile_id", ["", "../evil", "a/b", "Sim", "mit leerzeichen", "-start"])
def test_invalid_profile_id_is_rejected(tmp_path: Path, profile_id: str) -> None:
    with pytest.raises(ValueError):
        ProfileStore(config_dir=tmp_path, secret_store=FakeSecretStore(), profile=profile_id)


@pytest.mark.parametrize(
    "bad_credentials",
    [
        replace(SAMPLE, gateway=""),
        replace(SAMPLE, gateway="   "),
        replace(SAMPLE, gateway="vpn.example.org\nnext"),
        replace(SAMPLE, gateway="vpn example.org"),
        replace(SAMPLE, gateway="https://vpn.example.org/path"),
        replace(SAMPLE, gateway="user:pass@vpn.example.org"),
        replace(SAMPLE, gateway="vpn.example.org:500"),
        replace(SAMPLE, gateway="999.999.999.999"),
        replace(SAMPLE, gateway="-bad.example.org"),
        replace(SAMPLE, gateway="fe80::1%eth0"),
        replace(SAMPLE, username=""),
        replace(SAMPLE, username="   "),
        replace(SAMPLE, username="user\x00name"),
        replace(SAMPLE, username="a" * MAX_PROFILE_BYTES),
        replace(SAMPLE, psk=""),
        replace(SAMPLE, psk="psk\x00x"),
        replace(SAMPLE, password=""),
        replace(SAMPLE, password="pw\x00x"),
    ],
)
def test_incomplete_or_invalid_credentials_preserve_existing_profile(
    tmp_path: Path,
    bad_credentials: Credentials,
) -> None:
    secrets = FakeSecretStore()
    store = ProfileStore(config_dir=tmp_path, secret_store=secrets)
    store.save(SAMPLE)

    with pytest.raises(StorageError):
        store.save(bad_credentials)

    assert store.load() == SAMPLE
    assert len(secrets.items) == 2


def test_locked_keyring_on_save_preserves_existing_profile(tmp_path: Path) -> None:
    secrets = FakeSecretStore()
    store = ProfileStore(config_dir=tmp_path, secret_store=secrets)
    store.save(SAMPLE)

    secrets.locked = True
    with pytest.raises(KeyringError, match="gesperrt"):
        store.save(UPDATED)

    secrets.locked = False
    assert store.load() == SAMPLE


def test_keyring_locking_mid_save_never_mixes_old_and_new_profile(tmp_path: Path) -> None:
    secrets = FakeSecretStore()
    store = ProfileStore(config_dir=tmp_path, secret_store=secrets)
    store.save(SAMPLE)

    secrets.lock_on_set_kind = "password"
    with pytest.raises(KeyringError, match="gesperrt"):
        store.save(UPDATED)

    secrets.lock_on_set_kind = None
    secrets.locked = False
    assert store.load() == SAMPLE


def test_keyring_failure_on_first_save_leaves_no_orphan_secret(tmp_path: Path) -> None:
    secrets = FakeSecretStore()
    secrets.fail_set_kind = "password"
    store = ProfileStore(config_dir=tmp_path, secret_store=secrets)

    with pytest.raises(KeyringError):
        store.save(SAMPLE)

    assert secrets.items == {}
    assert not store.path.exists()


def test_json_write_failure_keeps_existing_profile_even_if_unlink_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secrets = FakeSecretStore()
    store = ProfileStore(config_dir=tmp_path, secret_store=secrets)
    store.save(SAMPLE)

    def fail_replace(src: Path, dst: Path) -> None:
        raise OSError("Kein Speicherplatz")

    def fail_unlink(self: Path, missing_ok: bool = False) -> None:
        raise PermissionError("Entfernen verweigert")

    monkeypatch.setattr("linux_ipsec_mfa.storage.profile.os.replace", fail_replace)
    monkeypatch.setattr(Path, "unlink", fail_unlink)

    with pytest.raises(StorageError, match="gespeichert"):
        store.save(UPDATED)

    assert store.load() == SAMPLE


def test_json_write_failure_cleans_temp_file_and_new_secrets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secrets = FakeSecretStore()
    store = ProfileStore(config_dir=tmp_path, secret_store=secrets)
    store.save(SAMPLE)

    def fail_replace(src: Path, dst: Path) -> None:
        raise OSError("Kein Speicherplatz")

    monkeypatch.setattr("linux_ipsec_mfa.storage.profile.os.replace", fail_replace)

    with pytest.raises(StorageError, match="gespeichert"):
        store.save(UPDATED)

    assert store.load() == SAMPLE
    assert len(secrets.items) == 2
    assert list(tmp_path.glob("*.tmp")) == []


def test_unsafe_config_dir_and_symlinks_are_rejected(tmp_path: Path) -> None:
    unsafe_dir = tmp_path / "unsafe"
    unsafe_dir.mkdir(mode=0o700)
    unsafe_dir.chmod(0o777)
    with pytest.raises(StorageError, match="Schreibrechte"):
        ProfileStore(config_dir=unsafe_dir, secret_store=FakeSecretStore()).save(SAMPLE)

    real_dir = tmp_path / "real"
    real_dir.mkdir(mode=0o700)
    link_dir = tmp_path / "linkdir"
    link_dir.symlink_to(real_dir)
    with pytest.raises(StorageError, match="Verzeichnis"):
        ProfileStore(config_dir=link_dir, secret_store=FakeSecretStore()).save(SAMPLE)

    target_file = tmp_path / "other.json"
    target_file.write_text("{}", encoding="utf-8")
    store = ProfileStore(config_dir=real_dir, secret_store=FakeSecretStore())
    store.path.symlink_to(target_file)
    with pytest.raises(StorageError):
        store.load()


def test_locked_keyring_on_load_raises_clear_error(tmp_path: Path) -> None:
    secrets = FakeSecretStore()
    store = ProfileStore(config_dir=tmp_path, secret_store=secrets)
    store.save(SAMPLE)

    secrets.locked = True
    with pytest.raises(KeyringError, match="gesperrt"):
        store.load()


def test_missing_secret_on_load_raises_clear_error(tmp_path: Path) -> None:
    secrets = FakeSecretStore()
    store = ProfileStore(config_dir=tmp_path, secret_store=secrets)
    store.save(SAMPLE)
    secret_id = json.loads(store.path.read_text(encoding="utf-8"))["secret_id"]
    secrets.items.pop((TEST_PROFILE_ID, secret_id, "password"))

    with pytest.raises(KeyringError, match="(?i)schlüsselbund"):
        store.load()


@pytest.mark.parametrize(
    "content",
    [
        "{kaputt",
        "1" * 5000,
        " " * (MAX_PROFILE_BYTES + 1),
        json.dumps(
            {
                "version": True,
                "profile": TEST_PROFILE_ID,
                "secret_id": "a" * 32,
                "gateway": "vpn.example.org",
                "username": "user",
            }
        ),
        json.dumps(
            {
                "version": 2,
                "profile": TEST_PROFILE_ID,
                "secret_id": "a" * 32,
                "gateway": "vpn.example.org",
                "username": "user",
            }
        ),
        json.dumps(
            {
                "version": 1,
                "profile": "fremd",
                "secret_id": "a" * 32,
                "gateway": "vpn.example.org",
                "username": "user",
            }
        ),
        json.dumps(
            {
                "version": 1,
                "profile": TEST_PROFILE_ID,
                "secret_id": "ungueltig",
                "gateway": "vpn.example.org",
                "username": "user",
            }
        ),
        json.dumps(
            {
                "version": 1,
                "profile": TEST_PROFILE_ID,
                "secret_id": "a" * 32,
                "gateway": "https://vpn.example.org/x",
                "username": "user",
            }
        ),
    ],
)
def test_corrupt_profile_file_raises_clear_error(tmp_path: Path, content: str) -> None:
    store = ProfileStore(config_dir=tmp_path, secret_store=FakeSecretStore())
    store.path.write_text(content, encoding="utf-8")

    with pytest.raises(StorageError):
        store.load()


def test_default_config_dir_respects_absolute_xdg_and_ignores_relative(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    xdg = tmp_path / "xdg"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    assert default_config_dir() == xdg / "linux-ipsec-mfa"

    monkeypatch.setenv("XDG_CONFIG_HOME", "relative/path")
    assert default_config_dir() == Path.home() / ".config" / "linux-ipsec-mfa"
