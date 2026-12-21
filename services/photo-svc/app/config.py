"""Runtime configuration loaded from environment variables."""

from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    storage_backend: Literal["s3", "memory"] = "s3"
    s3_bucket: str = "dwms-photos"
    s3_region: str = "us-east-1"
    s3_endpoint_url: str | None = None
    s3_access_key_id: str | None = None
    s3_secret_access_key: str | None = None

    photo_max_bytes: int = 5 * 1024 * 1024  # 5 MB
    max_photos_per_report: int = 10

    report_verification: Literal["auto", "required", "off"] = "auto"
    locations_service_url: str | None = None
    locations_report_path: str = "/reports/{report_id}"
    locations_timeout_seconds: float = 3.0

    jwt_issuer: str = "dwms-auth-service"
    jwt_audience: str = "dwms-microservices"
    jwt_leeway_seconds: int = 30
    jwks_cache_seconds: int = 3600
    auth_public_key: str | None = None
    auth_jwks_url: str | None = None


@lru_cache
def get_settings() -> Settings:
    return Settings()
