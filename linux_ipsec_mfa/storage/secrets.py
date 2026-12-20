# SPDX-License-Identifier: GPL-2.0-or-later
import contextlib
import re
from typing import Any, Protocol, runtime_checkable

APP_ID = "linux-ipsec-mfa"
SCHEMA_NAME = "de.linux_ipsec_mfa.Credentials"
KIND_LABELS = {"psk": "PSK", "password": "Passwort"}
_GENERATION_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


class StorageError(Exception):
    """Verständlicher Fehler beim Laden oder Speichern des Profils."""


class KeyringError(StorageError):
    """Fehler beim Zugriff auf den Systemschlüsselbund."""


@runtime_checkable
class SecretStore(Protocol):
    def get_pair(self, profile: str, generation: str) -> tuple[str, str] | None: ...

    def set_pair(self, profile: str, generation: str, psk: str, password: str) -> None: ...

    def delete_pair(self, profile: str, generation: str) -> None: ...


def _load_gi_modules() -> tuple[Any, Any]:
    try:
        import gi

        gi.require_version("Secret", "1")
        from gi.repository import GLib, Secret
    except (ImportError, ValueError):
        raise KeyringError(
            "Systemschlüsselbund-Bibliothek (gir1.2-secret-1) ist nicht verfügbar."
        ) from None
    return Secret, GLib


class LibsecretStore:
    """Speichert PSK und Passwort gemeinsam im entsperrten Standardschlüsselbund."""

    def __init__(
        self,
        *,
        secret_module: Any = None,
        glib_module: Any = None,
    ) -> None:
        self._secret = secret_module
        self._glib = glib_module
        self._schema: Any = None

    def get_pair(self, profile: str, generation: str) -> tuple[str, str] | None:
        secret, glib = self._modules()
        collection = self._open_default_collection(secret, glib)
        psk = self._lookup_in_collection(secret, glib, collection, profile, generation, "psk")
        password = self._lookup_in_collection(
            secret, glib, collection, profile, generation, "password"
        )
        if not psk or not password:
            return None
        return psk, password

    def set_pair(self, profile: str, generation: str, psk: str, password: str) -> None:
        secret, glib = self._modules()
        collection = self._open_default_collection(secret, glib)
        self._store_in_collection(secret, glib, collection, profile, generation, "psk", psk)
        try:
            self._store_in_collection(
                secret, glib, collection, profile, generation, "password", password
            )
        except Exception:
            with contextlib.suppress(KeyringError):
                self._delete_in_collection(secret, glib, collection, profile, generation, "psk")
            raise

    def delete_pair(self, profile: str, generation: str) -> None:
        secret, glib = self._modules()
        collection = self._open_default_collection(secret, glib)
        self._delete_in_collection(secret, glib, collection, profile, generation, "psk")
        self._delete_in_collection(secret, glib, collection, profile, generation, "password")

    def _lookup_in_collection(
        self,
        secret: Any,
        glib: Any,
        collection: Any,
        profile: str,
        generation: str,
        kind: str,
    ) -> str | None:
        attrs = self._attributes(profile, generation, kind)
        flags = secret.SearchFlags.ALL | secret.SearchFlags.LOAD_SECRETS
        try:
            items = collection.search_sync(self._build_schema(secret), attrs, flags, None)
        except glib.Error:
            raise KeyringError(
                "Zugangsdaten konnten nicht aus dem Systemschlüsselbund gelesen werden."
            ) from None
        if not items:
            return None
        if len(items) > 1:
            raise KeyringError(
                "Mehrdeutiger Eintrag im Systemschlüsselbund. Bitte Profil erneut speichern."
            )
        secret_value = items[0].get_secret()
        return None if secret_value is None else secret_value.get_text()

    def _store_in_collection(
        self,
        secret: Any,
        glib: Any,
        collection: Any,
        profile: str,
        generation: str,
        kind: str,
        value: str,
    ) -> None:
        attrs = self._attributes(profile, generation, kind)
        label = f"{APP_ID} ({profile}): {KIND_LABELS[kind]}"
        try:
            secret_value = secret.Value.new(value, -1, "text/plain")
            item = secret.Item.create_sync(
                collection,
                self._build_schema(secret),
                attrs,
                label,
                secret_value,
                secret.ItemCreateFlags.REPLACE,
                None,
            )
        except glib.Error:
            raise KeyringError(
                "Zugangsdaten konnten nicht im Systemschlüsselbund gespeichert werden."
            ) from None
        if item is None:
            raise KeyringError(
                "Zugangsdaten konnten nicht im Systemschlüsselbund gespeichert werden."
            )

    def _delete_in_collection(
        self,
        secret: Any,
        glib: Any,
        collection: Any,
        profile: str,
        generation: str,
        kind: str,
    ) -> None:
        attrs = self._attributes(profile, generation, kind)
        try:
            items = collection.search_sync(
                self._build_schema(secret),
                attrs,
                secret.SearchFlags.ALL,
                None,
            )
            for item in items:
                item.delete_sync(None)
        except glib.Error:
            raise KeyringError(
                "Zugangsdaten konnten nicht aus dem Systemschlüsselbund entfernt werden."
            ) from None

    def _modules(self) -> tuple[Any, Any]:
        if self._secret is None or self._glib is None:
            self._secret, self._glib = _load_gi_modules()
        return self._secret, self._glib

    def _build_schema(self, secret: Any) -> Any:
        if self._schema is None:
            string_type = secret.SchemaAttributeType.STRING
            self._schema = secret.Schema.new(
                SCHEMA_NAME,
                secret.SchemaFlags.NONE,
                {
                    "application": string_type,
                    "profile": string_type,
                    "generation": string_type,
                    "kind": string_type,
                },
            )
        return self._schema

    def _open_default_collection(self, secret: Any, glib: Any) -> Any:
        try:
            service = secret.Service.get_sync(secret.ServiceFlags.LOAD_COLLECTIONS, None)
            collection = secret.Collection.for_alias_sync(
                service,
                secret.COLLECTION_DEFAULT,
                secret.CollectionFlags.NONE,
                None,
            )
        except glib.Error:
            raise KeyringError("Systemschlüsselbund ist nicht erreichbar.") from None
        if collection is None:
            raise KeyringError("Kein Standardschlüsselbund verfügbar.")
        if collection.get_locked():
            raise KeyringError(
                "Systemschlüsselbund ist gesperrt. Bitte entsperren und erneut versuchen."
            )
        return collection

    @staticmethod
    def _attributes(profile: str, generation: str, kind: str) -> dict[str, str]:
        if kind not in KIND_LABELS:
            raise ValueError(f"Unbekannter Geheimnistyp: {kind}")
        if not _GENERATION_RE.fullmatch(generation):
            raise ValueError(f"Ungültige Generation: {generation!r}")
        return {
            "application": APP_ID,
            "profile": profile,
            "generation": generation,
            "kind": kind,
        }
