# SPDX-License-Identifier: GPL-2.0-or-later
import json
import os
import secrets as std_secrets
from pathlib import Path
from types import SimpleNamespace

import pytest

from linux_ipsec_mfa.core.connection import Credentials
from linux_ipsec_mfa.storage.profile import ProfileStore
from linux_ipsec_mfa.storage.secrets import KeyringError, LibsecretStore


class _FakeGLibError(Exception):
    pass


class _FakeValue:
    def __init__(self, text: str) -> None:
        self._text = text

    def get_text(self) -> str:
        return self._text


class _FakeItem:
    def __init__(self, collection: "_FakeCollection", key: tuple[str, str, str, str], text: str):
        self._collection = collection
        self._key = key
        self._value = _FakeValue(text)

    def get_secret(self) -> _FakeValue:
        return self._value

    def delete_sync(self, _cancellable: object) -> bool:
        return self._collection.items.pop(self._key, None) is not None


class _FakeCollection:
    def __init__(self, *, locked: bool = False) -> None:
        self._locked = locked
        self.items: dict[tuple[str, str, str, str], tuple[str, _FakeItem]] = {}

    def get_locked(self) -> bool:
        return self._locked

    def search_sync(
        self,
        _schema: object,
        attrs: dict[str, str],
        _flags: object,
        _cancellable: object,
    ) -> list[_FakeItem]:
        key = (attrs["application"], attrs["profile"], attrs["generation"], attrs["kind"])
        found = self.items.get(key)
        return [] if found is None else [found[1]]


class _FakeSecretModule:
    COLLECTION_DEFAULT = "default"
    SchemaFlags = SimpleNamespace(NONE=0)
    SchemaAttributeType = SimpleNamespace(STRING=0)
    ServiceFlags = SimpleNamespace(LOAD_COLLECTIONS=1)
    CollectionFlags = SimpleNamespace(NONE=0)
    SearchFlags = SimpleNamespace(ALL=1, LOAD_SECRETS=2)
    ItemCreateFlags = SimpleNamespace(REPLACE=1)
    Schema = SimpleNamespace(new=lambda name, flags, attrs: (name, flags, attrs))
    Service = SimpleNamespace(get_sync=lambda _flags, _cancellable: object())
    Value = SimpleNamespace(new=lambda value, _length, _ctype: _FakeValue(value))

    def __init__(
        self,
        *,
        locked: bool = False,
        missing_collection: bool = False,
        create_returns_none: bool = False,
        raise_on_store: bool = False,
        switch_collection_after_first_create: bool = False,
    ) -> None:
        self._missing_collection = missing_collection
        self._create_returns_none = create_returns_none
        self._raise_on_store = raise_on_store
        self._switch_after_first = switch_collection_after_first_create
        self.default_collection = _FakeCollection(locked=locked)
        self.other_collection = _FakeCollection(locked=False)
        self.labels: list[str] = []
        self.Collection = SimpleNamespace(for_alias_sync=self._for_alias_sync)
        self.Item = SimpleNamespace(create_sync=self._create_item_sync)

    def _for_alias_sync(self, _svc: object, _alias: str, _flags: object, _cancel: object) -> object:
        return None if self._missing_collection else self.default_collection

    def _create_item_sync(
        self,
        collection: _FakeCollection,
        _schema: object,
        attrs: dict[str, str],
        label: str,
        value: _FakeValue,
        _flags: object,
        _cancellable: object,
    ) -> _FakeItem | None:
        if self._raise_on_store:
            raise _FakeGLibError(f"boom with {value.get_text()}")
        if self._create_returns_none:
            return None
        key = (attrs["application"], attrs["profile"], attrs["generation"], attrs["kind"])
        item = _FakeItem(collection, key, value.get_text())
        self.labels.append(label)
        collection.items[key] = (label, item)
        if self._switch_after_first:
            self._switch_after_first = False
            self.default_collection = self.other_collection
        return item


_FAKE_GLIB = SimpleNamespace(Error=_FakeGLibError)
_GEN = "a" * 32


def test_libsecret_store_roundtrip_scoped_to_default_collection() -> None:
    secret_mod = _FakeSecretModule()
    other_key = ("linux-ipsec-mfa", "simulation", _GEN, "psk")
    secret_mod.other_collection.items[other_key] = (
        "other",
        _FakeItem(secret_mod.other_collection, other_key, "fremder-psk"),
    )
    store = LibsecretStore(secret_module=secret_mod, glib_module=_FAKE_GLIB)

    assert store.get_pair("simulation", _GEN) is None
    store.set_pair("simulation", _GEN, "geheimer-psk", "geheimes-pw")
    assert store.get_pair("simulation", _GEN) == ("geheimer-psk", "geheimes-pw")
    assert all("geheimer-psk" not in lbl and "geheimes-pw" not in lbl for lbl in secret_mod.labels)

    store.delete_pair("simulation", _GEN)
    assert store.get_pair("simulation", _GEN) is None
    assert other_key in secret_mod.other_collection.items


def test_libsecret_store_keeps_pair_in_same_collection_on_alias_switch() -> None:
    secret_mod = _FakeSecretModule(switch_collection_after_first_create=True)
    initial_collection = secret_mod.default_collection
    store = LibsecretStore(secret_module=secret_mod, glib_module=_FAKE_GLIB)

    store.set_pair("simulation", _GEN, "psk-wert", "pw-wert")
    assert len(initial_collection.items) == 2
    assert secret_mod.other_collection.items == {}


def test_libsecret_store_reports_locked_collection() -> None:
    store = LibsecretStore(secret_module=_FakeSecretModule(locked=True), glib_module=_FAKE_GLIB)

    with pytest.raises(KeyringError, match="gesperrt"):
        store.get_pair("simulation", _GEN)
    with pytest.raises(KeyringError, match="gesperrt"):
        store.set_pair("simulation", _GEN, "psk", "pw")


def test_libsecret_store_reports_missing_collection() -> None:
    store = LibsecretStore(
        secret_module=_FakeSecretModule(missing_collection=True),
        glib_module=_FAKE_GLIB,
    )

    with pytest.raises(KeyringError, match="(?i)schlüsselbund"):
        store.get_pair("simulation", _GEN)


def test_libsecret_store_hides_secret_on_glib_error() -> None:
    store = LibsecretStore(
        secret_module=_FakeSecretModule(raise_on_store=True),
        glib_module=_FAKE_GLIB,
    )

    with pytest.raises(KeyringError) as exc_info:
        store.set_pair("simulation", _GEN, "super-psk", "super-geheim")
    assert "super-psk" not in str(exc_info.value)
    assert "super-geheim" not in str(exc_info.value)


def test_libsecret_store_raises_when_create_returns_none() -> None:
    store = LibsecretStore(
        secret_module=_FakeSecretModule(create_returns_none=True),
        glib_module=_FAKE_GLIB,
    )

    with pytest.raises(KeyringError):
        store.set_pair("simulation", _GEN, "psk", "pw")


def test_real_libsecret_adapter_roundtrip_and_cleanup(tmp_path: Path) -> None:
    if os.environ.get("LINUX_IPSEC_MFA_LIVE_KEYRING") != "1":
        pytest.skip("Echter Schlüsselbundtest nur mit LINUX_IPSEC_MFA_LIVE_KEYRING=1")

    profile_id = f"selftest-{std_secrets.token_hex(8)}"
    secrets = LibsecretStore()
    first = Credentials(
        gateway="vpn.example.org",
        username="test-benutzer",
        psk="probe-psk-1",
        password="probe-passwort-1",
    )
    second = Credentials(
        gateway="vpn2.example.org",
        username="test-benutzer-2",
        psk="probe-psk-2",
        password="probe-passwort-2",
    )
    store = ProfileStore(config_dir=tmp_path, secret_store=secrets, profile=profile_id)
    last_gen: str | None = None
    try:
        store.save(first)
        first_gen = json.loads(store.path.read_text(encoding="utf-8"))["secret_id"]
        last_gen = first_gen
        reloaded = ProfileStore(config_dir=tmp_path, secret_store=secrets, profile=profile_id)
        assert reloaded.load() == first

        store.save(second)
        second_gen = json.loads(store.path.read_text(encoding="utf-8"))["secret_id"]
        last_gen = second_gen
        assert second_gen != first_gen
        assert secrets.get_pair(profile_id, first_gen) is None
        reloaded = ProfileStore(config_dir=tmp_path, secret_store=secrets, profile=profile_id)
        assert reloaded.load() == second
    finally:
        if last_gen is not None:
            secrets.delete_pair(profile_id, last_gen)

    assert last_gen is not None
    assert secrets.get_pair(profile_id, last_gen) is None
