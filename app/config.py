from __future__ import annotations

import os
from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "rider-recruit-security-compliance"
    api_prefix: str = "/api/v1"
    database_url: str = "sqlite:///./local_dev.db"
    redis_url: str = ""

    jwt_secret: str = "dev-only-jwt-secret-change-in-production-32bytes"
    jwt_algorithm: str = "HS256"
    session_token_secret: str = "dev-only-session-secret-change-in-production"

    kms_provider: str = "local_file"  # local_file | hashicorp_vault
    kms_key_file: str = "./local_kms_keys.json"
    vault_addr: str = "http://127.0.0.1:8200"
    vault_token: str = ""
    vault_transit_key: str = "rider-pii-key"

    retention_unhired_days: int = 90
    retention_dialogue_days: int = 30
    retention_minor_hours: int = 24
    retention_audit_days: int = 185  # >= 6 months

    anomaly_view_window_sec: int = 60
    anomaly_view_threshold: int = 10
    anomaly_export_threshold: int = 3

    llm_base_url: str = "http://127.0.0.1:8080/v1"
    llm_model: str = "local-mock-model"
    llm_api_key: str = "mock-key"
    webhook_hmac_secret: str = "dev-only-webhook-secret-change-in-production"


@lru_cache
def get_settings() -> Settings:
    return Settings()


def reset_settings_cache() -> None:
    get_settings.cache_clear()
