from __future__ import annotations

import base64
import json
import os
import secrets
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class KeyMaterial:
    version: str
    raw_key: bytes  # 32 bytes for AES-256-GCM


class KMSProvider(ABC):
    """Pluggable KMS interface separating encryption keys from the database."""

    @abstractmethod
    def get_active_key(self) -> KeyMaterial:
        ...

    @abstractmethod
    def get_key(self, version: str) -> KeyMaterial:
        ...

    @abstractmethod
    def get_hmac_key(self) -> bytes:
        ...

    @abstractmethod
    def rotate_key(self) -> KeyMaterial:
        ...

    @abstractmethod
    def list_versions(self) -> list[str]:
        ...


class LocalFileKMSProvider(KMSProvider):
    """
    File-backed local KMS simulator keeping keys strictly outside the SQL database.
    Supports multi-version key rotation while preserving prior versions for decryption.
    """

    def __init__(self, key_file_path: str) -> None:
        self.path = Path(key_file_path)
        self._ensure_initialized()

    def _load(self) -> dict[str, Any]:
        with self.path.open("r", encoding="utf-8") as fh:
            return json.load(fh)

    def _save(self, payload: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.path.with_suffix(".tmp")
        with tmp_path.open("w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        os.chmod(tmp_path, 0o600)
        tmp_path.replace(self.path)

    def _ensure_initialized(self) -> None:
        if self.path.exists():
            return
        initial = {
            "active_version": "v1",
            "hmac_key_b64": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
            "keys": {
                "v1": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
            },
        }
        self._save(initial)

    def get_active_key(self) -> KeyMaterial:
        data = self._load()
        ver = data["active_version"]
        return KeyMaterial(version=ver, raw_key=base64.b64decode(data["keys"][ver]))

    def get_key(self, version: str) -> KeyMaterial:
        data = self._load()
        if version not in data["keys"]:
            raise KeyError(f"Unknown KMS key version: {version}")
        return KeyMaterial(version=version, raw_key=base64.b64decode(data["keys"][version]))

    def get_hmac_key(self) -> bytes:
        data = self._load()
        return base64.b64decode(data["hmac_key_b64"])

    def rotate_key(self) -> KeyMaterial:
        data = self._load()
        existing_nums = [
            int(v[1:]) for v in data["keys"].keys() if v.startswith("v") and v[1:].isdigit()
        ]
        next_ver = f"v{(max(existing_nums) if existing_nums else 0) + 1}"
        new_raw = secrets.token_bytes(32)
        data["keys"][next_ver] = base64.b64encode(new_raw).decode("ascii")
        data["active_version"] = next_ver
        self._save(data)
        return KeyMaterial(version=next_ver, raw_key=new_raw)

    def list_versions(self) -> list[str]:
        data = self._load()
        return sorted(data["keys"].keys(), key=lambda v: int(v[1:]) if v[1:].isdigit() else 0)


class HashiCorpVaultKMSProvider(KMSProvider):
    """
    Production adapter targeting HashiCorp Vault KV/Transit HTTP API.
    Derives/fetches versioned 256-bit DEKs from Vault so keys never touch the SQL database.
    """

    def __init__(self, vault_addr: str, vault_token: str, key_name: str = "rider-pii-key") -> None:
        cleaned = vault_addr.strip().rstrip("/")
        if not cleaned.startswith(("https://", "http://")):
            raise ValueError("vault_addr must use http:// or https:// scheme")
        self.vault_addr = cleaned
        self.vault_token = vault_token
        self.key_name = key_name

    def _headers(self) -> dict[str, str]:
        return {"X-Vault-Token": self.vault_token}

    def _fetch_secret(self) -> dict[str, Any]:
        req = urllib.request.Request(
            f"{self.vault_addr}/v1/secret/data/kms/{self.key_name}",
            headers=self._headers(),
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=5.0) as resp:  # nosec B310
            return json.loads(resp.read().decode("utf-8"))["data"]["data"]

    def get_active_key(self) -> KeyMaterial:
        data = self._fetch_secret()
        ver = data["active_version"]
        return KeyMaterial(version=ver, raw_key=base64.b64decode(data["keys"][ver]))

    def get_key(self, version: str) -> KeyMaterial:
        data = self._fetch_secret()
        if version not in data["keys"]:
            raise KeyError(f"Vault KMS key version not found: {version}")
        return KeyMaterial(version=version, raw_key=base64.b64decode(data["keys"][version]))

    def get_hmac_key(self) -> bytes:
        data = self._fetch_secret()
        return base64.b64decode(data["hmac_key_b64"])

    def rotate_key(self) -> KeyMaterial:
        data = self._fetch_secret()
        nums = [int(v[1:]) for v in data["keys"] if v.startswith("v") and v[1:].isdigit()]
        next_ver = f"v{(max(nums) if nums else 0) + 1}"
        new_raw = secrets.token_bytes(32)
        data["keys"][next_ver] = base64.b64encode(new_raw).decode("ascii")
        data["active_version"] = next_ver
        body = json.dumps({"data": data}).encode("utf-8")
        req = urllib.request.Request(
            f"{self.vault_addr}/v1/secret/data/kms/{self.key_name}",
            data=body,
            headers={**self._headers(), "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5.0):  # nosec B310
            pass
        return KeyMaterial(version=next_ver, raw_key=new_raw)

    def list_versions(self) -> list[str]:
        data = self._fetch_secret()
        return sorted(data["keys"].keys(), key=lambda v: int(v[1:]) if v[1:].isdigit() else 0)


_kms_instance: KMSProvider | None = None


def get_kms_provider() -> KMSProvider:
    global _kms_instance
    if _kms_instance is None:
        from app.config import get_settings

        settings = get_settings()
        if settings.kms_provider == "hashicorp_vault":
            _kms_instance = HashiCorpVaultKMSProvider(
                vault_addr=settings.vault_addr,
                vault_token=settings.vault_token,
                key_name=settings.vault_transit_key,
            )
        else:
            _kms_instance = LocalFileKMSProvider(settings.kms_key_file)
    return _kms_instance


def set_kms_provider(provider: KMSProvider | None) -> None:
    global _kms_instance
    _kms_instance = provider
