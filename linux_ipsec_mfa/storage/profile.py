# SPDX-License-Identifier: GPL-2.0-or-later
import contextlib
import json
import os
import re
import secrets as std_secrets
import stat
import tempfile
from pathlib import Path

from linux_ipsec_mfa.core.connection import Credentials
from linux_ipsec_mfa.core.validation import (
    normalize_credentials,
    validate_network_options,
    validate_public_fields,
)
from linux_ipsec_mfa.storage.secrets import APP_ID, KeyringError, LibsecretStore, SecretStore
from linux_ipsec_mfa.storage.secrets import StorageError as StorageError

TEST_PROFILE_ID = "simulation"
REAL_PROFILE_ID = "enviatel"
PROFILE_VERSION = 1
MAX_PROFILE_BYTES = 16_384
_PROFILE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_SECRET_ID_RE = re.compile(r"^[a-f0-9]{32}$")


def default_config_dir() -> Path:
    raw = os.environ.get("XDG_CONFIG_HOME", "")
    if raw:
        candidate = Path(raw)
        if candidate.is_absolute():
            return candidate / APP_ID
    return Path.home() / ".config" / APP_ID


def _read_regular_file(path: Path) -> str | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise StorageError("Gespeichertes Profil konnte nicht gelesen werden.") from error

    try:
        with os.fdopen(fd, "rb") as handle:
            st = os.fstat(handle.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise StorageError("Gespeichertes Profil ist keine reguläre Datei.")
            raw = handle.read(MAX_PROFILE_BYTES + 1)
    except StorageError:
        raise
    except OSError as error:
        raise StorageError("Gespeichertes Profil konnte nicht gelesen werden.") from error

    if len(raw) > MAX_PROFILE_BYTES:
        raise StorageError("Gespeichertes Profil ist zu groß.")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise StorageError("Gespeichertes Profil konnte nicht gelesen werden.") from error


class ProfileStore:
    """Speichert Gateway und Benutzername als JSON, PSK und Passwort im Schlüsselbund."""

    def __init__(
        self,
        config_dir: Path | None = None,
        secret_store: SecretStore | None = None,
        profile: str = TEST_PROFILE_ID,
    ) -> None:
        if not _PROFILE_ID_RE.fullmatch(profile):
            raise ValueError(f"Ungültige Profilkennung: {profile!r}")
        self._config_dir = config_dir if config_dir is not None else default_config_dir()
        self._secrets = secret_store if secret_store is not None else LibsecretStore()
        self._profile = profile

    @property
    def profile(self) -> str:
        return self._profile

    @property
    def path(self) -> Path:
        return self._config_dir / f"profile-{self._profile}.json"

    def load(self) -> Credentials | None:
        self._check_existing_dir()
        loaded = self._read_profile_file()
        if loaded is None:
            return None
        gateway, username, secret_id, dns_servers, dns_domains, remote_subnets = loaded
        pair = self._secrets.get_pair(self._profile, secret_id)
        if pair is None:
            raise KeyringError(
                "PSK oder Passwort fehlt im Systemschlüsselbund. Bitte Profil erneut speichern."
            )
        psk, password = pair
        return Credentials(
            gateway=gateway,
            username=username,
            psk=psk,
            password=password,
            dns_servers=dns_servers,
            dns_domains=dns_domains,
            remote_subnets=remote_subnets,
        )

    def save(self, credentials: Credentials) -> None:
        try:
            clean = normalize_credentials(credentials)
        except ValueError as error:
            raise StorageError(str(error)) from error

        new_secret_id = std_secrets.token_hex(16)
        payload = self._serialize_profile(clean, new_secret_id)
        self._prepare_config_dir()
        previous_secret_id = self._existing_secret_id()

        self._secrets.set_pair(self._profile, new_secret_id, clean.psk, clean.password)
        try:
            self._write_profile_file(payload)
        except Exception:
            self._delete_quietly(new_secret_id)
            raise

        if previous_secret_id is not None:
            self._delete_quietly(previous_secret_id)

    def _delete_quietly(self, secret_id: str) -> None:
        with contextlib.suppress(KeyringError):
            self._secrets.delete_pair(self._profile, secret_id)

    def _existing_secret_id(self) -> str | None:
        try:
            loaded = self._read_profile_file()
        except StorageError:
            return None
        return None if loaded is None else loaded[2]

    def _check_existing_dir(self) -> None:
        try:
            st = os.lstat(self._config_dir)
        except FileNotFoundError:
            return
        except OSError as error:
            raise StorageError("Konfigurationsverzeichnis ist nicht zugänglich.") from error
        self._assert_safe_dir_stat(st)

    def _prepare_config_dir(self) -> None:
        try:
            self._config_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            st = os.lstat(self._config_dir)
        except OSError as error:
            raise StorageError("Konfigurationsverzeichnis konnte nicht angelegt werden.") from error
        self._assert_safe_dir_stat(st)

    @staticmethod
    def _assert_safe_dir_stat(st: os.stat_result) -> None:
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise StorageError("Konfigurationsverzeichnis ist ungültig (kein echtes Verzeichnis).")
        if st.st_uid != os.getuid() or (st.st_mode & 0o022) != 0:
            raise StorageError("Konfigurationsverzeichnis hat unsichere Schreibrechte.")

    def _serialize_profile(self, credentials: Credentials, secret_id: str) -> str:
        payload = (
            json.dumps(
                {
                    "version": PROFILE_VERSION,
                    "profile": self._profile,
                    "secret_id": secret_id,
                    "gateway": credentials.gateway,
                    "username": credentials.username,
                    "dns_servers": list(credentials.dns_servers),
                    "dns_domains": list(credentials.dns_domains),
                    "remote_subnets": list(credentials.remote_subnets),
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n"
        )
        if len(payload.encode("utf-8")) > MAX_PROFILE_BYTES:
            raise StorageError("Profildaten überschreiten die zulässige Größe.")
        return payload

    def _read_profile_file(
        self,
    ) -> tuple[str, str, str, tuple[str, ...], tuple[str, ...], tuple[str, ...]] | None:
        raw = _read_regular_file(self.path)
        if raw is None:
            return None
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, ValueError) as error:
            raise StorageError("Gespeichertes Profil ist beschädigt.") from error

        secret_id = data.get("secret_id") if isinstance(data, dict) else None
        if (
            not isinstance(data, dict)
            or type(data.get("version")) is not int
            or data["version"] != PROFILE_VERSION
            or data.get("profile") != self._profile
            or not isinstance(secret_id, str)
            or not _SECRET_ID_RE.fullmatch(secret_id)
            or not isinstance(data.get("gateway"), str)
            or not isinstance(data.get("username"), str)
        ):
            raise StorageError("Gespeichertes Profil hat ein ungültiges Format.")
        raw_dns = data.get("dns_servers", [])
        raw_domains = data.get("dns_domains", [])
        raw_subnets = data.get("remote_subnets", [])
        if (
            not isinstance(raw_dns, list)
            or not isinstance(raw_domains, list)
            or not isinstance(raw_subnets, list)
        ):
            raise StorageError("Gespeichertes Profil hat ein ungültiges Format.")
        try:
            gateway, username = validate_public_fields(data["gateway"], data["username"])
            dns_servers, dns_domains, remote_subnets = validate_network_options(
                raw_dns, raw_domains, raw_subnets
            )
        except ValueError as error:
            raise StorageError(str(error)) from error
        return gateway, username, secret_id, dns_servers, dns_domains, remote_subnets

    def _write_profile_file(self, payload: str) -> None:
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self._config_dir,
                prefix=f".profile-{self._profile}-",
                suffix=".tmp",
                delete=False,
            ) as handle:
                tmp_path = Path(handle.name)
                os.chmod(tmp_path, 0o600)
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, self.path)
        except OSError as error:
            if tmp_path is not None:
                with contextlib.suppress(OSError):
                    tmp_path.unlink(missing_ok=True)
            raise StorageError(
                "Profil konnte nicht gespeichert werden. Das bisherige Profil bleibt unverändert."
            ) from error
