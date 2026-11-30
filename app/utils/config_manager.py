"""Configuration persistence manager with encryption for sensitive values."""

from __future__ import annotations

import base64
import json
import logging
import os
import platform
import stat
import tempfile
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from filelock import FileLock

from app import config as C
from app.contracts.blobs import UnsupportedBlobVersion, decode_blob

logger = logging.getLogger(__name__)

# Keys that should be encrypted
SENSITIVE_KEYS = {
    "cfg_vt_key",
    "cfg_greynoise_key",
    "cfg_shodan_key",
    "cfg_abuseipdb_key",
    "cfg_otx_key",
    "cfg_openai_key",  # LM Studio API key (legacy name, encrypted at rest)
    "cfg_openai_cloud_key",  # OpenAI cloud provider key
    "cfg_anthropic_key",  # Anthropic provider key
}

# On-disk record of keys the user actually set. Underscore keys are not settings.
_EXPLICIT_RECORD = "_explicit_keys"
_MISSING = object()
# Provider API keys shorter than this are rejected at both settings saves.
MIN_PROVIDER_KEY_LENGTH = 8
# Setting names already reported as too short to send. One warning per name.
_UNUSABLE_PROVIDER_KEYS_WARNED: set[str] = set()

# Default configuration values
DEFAULT_CONFIG = {
    "cfg_egress_policy": "offline",
    "cfg_llm_endpoint": C.LM_BASE_URL,
    "cfg_llm_model": C.LM_MODEL,
    "cfg_llm_language": "US English",
    "cfg_llm_provider": "lmstudio",
    "cfg_llm_context_window": C.LLM_CONTEXT_WINDOW_DEFAULT,
    "cfg_llm_unlimited_context": False,
    "cfg_openai_model": "gpt-4o",
    "cfg_openai_base_url": "",
    "cfg_anthropic_model": "claude-opus-4-8",
    "cfg_openai_auth_mode": "api_key",  # "api_key" | "subscription" (signed-in Codex CLI)
    "cfg_anthropic_auth_mode": "api_key",  # "api_key" | "subscription" (signed-in Claude Code CLI)
    "cfg_openai_subscription_model": "",  # blank = the CLI's default model
    "cfg_anthropic_subscription_model": "",
    "cfg_pyshark_limit": 200000,
    "cfg_osint_top_ips": 50,
    "cfg_osint_cache_enabled": False,  # Enable/disable OSINT response caching
    "cfg_detection_profile": "default",
    "cfg_yara_rules_dir": "",  # User-configured YARA rules directory
    "cfg_vt_key": "",
    "cfg_greynoise_key": "",
    "cfg_shodan_key": "",
    "cfg_abuseipdb_key": "",
    "cfg_otx_key": "",
    "cfg_openai_key": "",
    "cfg_openai_cloud_key": "",
    "cfg_anthropic_key": "",
}


def _values_match(left: Any, right: Any) -> bool:
    """True when two setting values are the same, without treating bools as ints."""
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left is right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    return type(left) is type(right) and left == right


def usable_stored_provider_key(key: str, value: Any) -> str:
    """Return a stored provider key that is long enough to send.

    Legacy files can still hold a 1–7 character secret. Those values stay in
    ``load()`` but are unset for provider calls, so they are never placed on a
    request or copied into an error string. Empty and whitespace stay unset
    without a warning. The warning names the setting and is logged once per
    key name.

    Args:
        key: Config setting name, used only in the warning.
        value: Stored secret. The secret itself is not logged.

    Returns:
        The stripped key, or ``""`` when it is missing or shorter than
        ``MIN_PROVIDER_KEY_LENGTH``.
    """
    text = value.strip() if isinstance(value, str) else ""
    if not text:
        return ""
    if len(text) >= MIN_PROVIDER_KEY_LENGTH:
        return text
    if key not in _UNUSABLE_PROVIDER_KEYS_WARNED:
        _UNUSABLE_PROVIDER_KEYS_WARNED.add(key)
        logger.warning(
            "Ignoring stored %s: provider API keys shorter than %s characters are unset",
            key,
            MIN_PROVIDER_KEY_LENGTH,
        )
    return ""


class ConfigManager:
    """Persist settings with a random, separately stored Fernet key.

    Legacy machine-derived ciphertext is read only for atomic migration. New
    ciphertext can be decrypted only with the protected key file (or injected
    PCAP_HUNTER_CONFIG_KEY). Back up that key together with the configuration.
    """

    _LEGACY_SALT = b"pcap_hunter_v1_salt"

    def __init__(self, config_path: str | Path | None = None):
        self.config_path = Path(config_path or Path.home() / ".pcap_hunter_config.json")
        self.config_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.key_path = Path(os.getenv("PCAP_HUNTER_CONFIG_KEY_FILE") or str(self.config_path) + ".key")
        self.legacy_key_path = Path(str(self.config_path) + ".key")
        self._file_lock: FileLock | None = None
        self._file_lock_pid = -1
        self.defaults = DEFAULT_CONFIG.copy()
        with self._lock:
            self._fernet = Fernet(self._master_key())

    @property
    def _lock(self) -> FileLock:
        """Return this process's lock on the config file.

        filelock refuses to acquire a lock object that was created in another
        process, and the analysis workers are forked from a parent that has
        usually loaded the configuration already. Building the lock per process
        keeps a forked worker able to read saved settings and API keys.
        """
        pid = os.getpid()
        if self._file_lock is None or self._file_lock_pid != pid:
            self._file_lock = FileLock(str(self.config_path) + ".lock", timeout=30, mode=0o600)
            self._file_lock_pid = pid
        return self._file_lock

    def _master_key(self) -> bytes:
        injected = os.getenv("PCAP_HUNTER_CONFIG_KEY")
        if injected:
            key = injected.encode("ascii")
            Fernet(key)  # Validate without logging its value.
            return key
        try:
            self.key_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with FileLock(str(self.key_path) + ".lock", timeout=30, mode=0o600):
                return self._file_master_key()
        except OSError as exc:
            raise OSError(f"Configuration encryption key location is inaccessible: {self.key_path}") from exc

    def _file_master_key(self) -> bytes:
        if not self.key_path.exists():
            saved = self._read_saved()
            if self.key_path != self.legacy_key_path and self.legacy_key_path.exists():
                key = self._read_key_file(self.legacy_key_path)
                self._validate_key_for_saved(key, saved)
                fd, name = tempfile.mkstemp(prefix=".pcap-key-", dir=self.key_path.parent)
                try:
                    with os.fdopen(fd, "wb") as output:
                        output.write(key)
                        output.flush()
                        os.fsync(output.fileno())
                    os.replace(name, self.key_path)
                finally:
                    Path(name).unlink(missing_ok=True)
            else:
                if any(isinstance(v, str) and v.startswith("ENC2[") for v in saved.values()):
                    raise ValueError("Saved configuration encryption key is missing; restore the key backup.")
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                try:
                    fd = os.open(self.key_path, flags, 0o600)
                except FileExistsError:
                    pass
                else:
                    with os.fdopen(fd, "wb") as output:
                        output.write(Fernet.generate_key())
                        output.flush()
                        os.fsync(output.fileno())
        key = self._read_key_file(self.key_path)
        if self.key_path != self.legacy_key_path and self.legacy_key_path.exists():
            self._validate_key_for_saved(key, self._read_saved())
            self.legacy_key_path.unlink()
        return key

    @staticmethod
    def _read_key_file(path: Path) -> bytes:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or (os.name == "posix" and info.st_mode & 0o077):
                raise ValueError("Configuration encryption key must be a private regular file (mode 0600).")
            key = source.read(128).strip()
        Fernet(key)
        return key

    @staticmethod
    def _validate_key_for_saved(key: bytes, saved: dict[str, Any]) -> None:
        fernet = Fernet(key)
        for name in SENSITIVE_KEYS:
            value = saved.get(name)
            if isinstance(value, str) and value.startswith("ENC2["):
                try:
                    fernet.decrypt(value[5:-1].encode())
                except Exception as exc:
                    raise ValueError(
                        "Saved credentials cannot be decrypted; restore the configuration and key backup."
                    ) from exc

    def _read_saved(self, *, strict: bool = False) -> dict[str, Any]:
        try:
            raw = self.config_path.read_bytes()
        except FileNotFoundError:
            return {}
        try:
            return decode_blob("saved_config", raw)
        except UnsupportedBlobVersion:
            raise
        except (TypeError, ValueError):
            if strict:
                raise
            return {}

    def _legacy_fernet(self, saved: dict) -> Fernet:
        salt = base64.b64decode(saved["_salt"], validate=True) if saved.get("_salt") else self._LEGACY_SALT
        identity = f"{os.getenv('USER', os.getenv('USERNAME', 'user'))}@{platform.node()}".encode()
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=100000)
        return Fernet(base64.urlsafe_b64encode(kdf.derive(identity)))

    def _encrypt(self, value: str) -> str:
        return "ENC2[" + self._fernet.encrypt(value.encode()).decode() + "]" if value else ""

    def _decode(self, value: Any, saved: dict) -> str:
        if value is None:
            return ""
        if not isinstance(value, str):
            raise ValueError("Saved credential has an invalid format.")
        try:
            if value.startswith("ENC2["):
                return self._fernet.decrypt(value[5:-1].encode()).decode()
            if value.startswith("ENC["):
                return self._legacy_fernet(saved).decrypt(value[4:-1].encode()).decode()
            return value
        except Exception as exc:
            raise ValueError(
                "Saved credentials cannot be decrypted; restore the configuration and key backup."
            ) from exc

    def load(self) -> dict[str, Any]:
        with self._lock:
            saved = self._read_saved()
            config = self.defaults.copy()
            migration = False
            for key, value in saved.items():
                if key.startswith("_"):
                    continue
                config[key] = self._decode(value, saved) if key in SENSITIVE_KEYS else value
                if key in SENSITIVE_KEYS and value and not value.startswith("ENC2["):
                    migration = True
            if migration:
                # The pre-migration file has no explicit-key record. Keep only
                # keys that were really stored and differ from the built-in
                # default; do not promote the merged defaults being rewritten.
                # A credential that still needs encryption stays explicit.
                explicit = self._explicit_from_raw(saved)
                for key, value in saved.items():
                    if (
                        isinstance(key, str)
                        and key in SENSITIVE_KEYS
                        and isinstance(value, str)
                        and value
                        and not value.startswith("ENC2[")
                    ):
                        explicit.add(key)
                self._save_locked(config, explicit)
            return config

    def _explicit_from_raw(self, raw: dict[str, Any], *, skip_unreadable: bool = False) -> set[str]:
        """Keys the user set, from the on-disk record or a legacy file.

        A file written by this version lists them in ``_explicit_keys``. A legacy
        file has no record. When that file is sparse (it holds half or fewer of
        ``DEFAULT_CONFIG``), every stored key is explicit, including a value
        equal to the default — that file is a chosen save, not a dump of
        defaults. When the file materialized most of ``DEFAULT_CONFIG``, a
        stored value equal to the default is not explicit. That is the one
        compromise for save-all files: a user who saved the default itself
        before the record existed cannot be told apart until they save again.
        """
        recorded = raw.get(_EXPLICIT_RECORD)
        if isinstance(recorded, list):
            return {key for key in recorded if isinstance(key, str) and key and not key.startswith("_")}
        present = [key for key in raw if isinstance(key, str) and key and not key.startswith("_")]
        materialized = sum(1 for key in DEFAULT_CONFIG if key in raw)
        if materialized * 2 <= len(DEFAULT_CONFIG):
            return set(present)
        explicit: set[str] = set()
        for key in present:
            value = raw[key]
            try:
                decoded = self._decode(value, raw) if key in SENSITIVE_KEYS else value
            except ValueError:
                if not skip_unreadable:
                    raise
                logger.warning("saved_credential_unreadable: skipping %s", key)
                continue
            default = DEFAULT_CONFIG.get(key, _MISSING)
            if default is _MISSING or not _values_match(decoded, default):
                explicit.add(key)
        return explicit

    def load_saved(self) -> dict[str, Any]:
        """Return only keys the user explicitly saved, with secrets decrypted.

        Unlike :meth:`load`, built-in defaults are not merged in, and defaults
        that a writer materialized into the file are omitted. A key listed in
        ``_explicit_keys`` is returned even when its value equals the default.
        Unreadable credentials are logged and omitted; other settings remain usable.

        Returns:
            The decoded explicit configuration, without ``DEFAULT_CONFIG`` fillers.
        """
        with self._lock:
            raw = self._read_saved()
            saved: dict[str, Any] = {}
            for key in self._explicit_from_raw(raw, skip_unreadable=True):
                if key not in raw:
                    continue
                value = raw[key]
                try:
                    saved[key] = self._decode(value, raw) if key in SENSITIVE_KEYS else value
                except ValueError:
                    logger.warning("saved_credential_unreadable: skipping %s", key)
            return saved

    def load_saved_value(self, key: str) -> Any | None:
        """Read one explicit setting without decrypting unrelated credentials.

        Args:
            key: Configuration key to read.

        Returns:
            The saved value, or ``None`` when the key was not explicitly saved.
        """
        if not isinstance(key, str) or not key or key.startswith("_"):
            raise ValueError("Invalid saved setting name")
        with self._lock:
            raw = self._read_saved(strict=True)
            recorded = raw.get(_EXPLICIT_RECORD)
            if _EXPLICIT_RECORD in raw and (
                not isinstance(recorded, list) or any(not isinstance(name, str) for name in recorded)
            ):
                raise ValueError("Invalid explicit settings record")
            if key not in raw:
                if isinstance(recorded, list) and key in recorded:
                    raise ValueError("Explicit setting has no saved value")
                return None
            if isinstance(recorded, list):
                if key not in recorded:
                    return None
            elif sum(1 for name in DEFAULT_CONFIG if name in raw) * 2 > len(DEFAULT_CONFIG):
                default = DEFAULT_CONFIG.get(key, _MISSING)
                value = self._decode(raw[key], raw) if key in SENSITIVE_KEYS else raw[key]
                if default is not _MISSING and _values_match(value, default):
                    return None
            value = raw[key]
            if key == "cfg_egress_policy" and value is None:
                raise ValueError("Saved egress policy is null")
            return self._decode(value, raw) if key in SENSITIVE_KEYS else value

    def explicit_keys(self) -> set[str]:
        """Return keys the user saved, excluding defaults filled in by :meth:`load`.

        See :meth:`_explicit_from_raw` for legacy files that have no record.
        """
        with self._lock:
            return self._explicit_from_raw(self._read_saved())

    def _save_locked(self, config: dict[str, Any], explicit: set[str]) -> None:
        names = sorted(key for key in explicit if isinstance(key, str) and not key.startswith("_") and key in config)
        saved: dict[str, Any] = {"schema_version": 1, "_encryption_version": 2, _EXPLICIT_RECORD: names}
        for key, value in config.items():
            if isinstance(key, str) and key != "schema_version" and not key.startswith("_"):
                saved[key] = self._encrypt(str(value) if value else "") if key in SENSITIVE_KEYS else value
        fd, name = tempfile.mkstemp(prefix=".pcap-config-", dir=self.config_path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as output:
                json.dump(saved, output, indent=2)
                output.flush()
                os.fsync(output.fileno())
            os.replace(name, self.config_path)
        finally:
            Path(name).unlink(missing_ok=True)

    def save(self, config: dict[str, Any], *, explicit: set[str] | None = None) -> None:
        """Write ``config``.

        ``explicit`` is the full set of keys the user has set. When it is omitted,
        every non-reserved key in ``config`` is recorded as explicit — that is a
        direct write of chosen keys, including a value equal to the default.
        Callers that persist a merged default dict (``set``, settings save,
        legacy migration) must pass the real set so untouched defaults stay
        overridable by the environment.
        """
        if not isinstance(config, dict):
            raise TypeError("Config must be a dictionary")
        if explicit is None:
            chosen = {key for key in config if isinstance(key, str) and not key.startswith("_")}
        else:
            chosen = set(explicit)
        with self._lock:
            self._save_locked(config, chosen)

    def get(self, key: str, default: Any = None) -> Any:
        return self.load().get(key, default)

    def set(self, key: str, value: Any) -> None:
        """Set one key and remember it as explicit, even when it equals the default.

        The merged configuration is what gets written, but keys filled in from
        ``DEFAULT_CONFIG`` are not added to the explicit-key record.
        """
        with self._lock:
            explicit = self._explicit_from_raw(self._read_saved())
            explicit.add(key)
            config = self.load()
            config[key] = value
            self._save_locked(config, explicit)

    def clear(self) -> None:
        with self._lock:
            self.config_path.unlink(missing_ok=True)


# Global instance for convenience
_config_manager: ConfigManager | None = None


def get_config_manager(config_path: str | Path | None = None) -> ConfigManager:
    """Get or create the global config manager instance."""
    global _config_manager
    if _config_manager is None:
        _config_manager = ConfigManager(config_path)
    return _config_manager
