from __future__ import annotations

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_prefix="DRA_",
        env_file=".env",
        extra="ignore",
    )

    app_name: str = "Dependency Risk Analyzer"
    app_version: str = "0.1.0"
    api_v1_prefix: str = "/api/v1"
    cors_origins: str = "http://localhost:5173"
    db_path: str = "./data/dependency-risk-analyzer.db"
    max_running_analyses: int = Field(default=2, ge=1)
    max_queued_analyses: int = Field(default=5, ge=0)
    analysis_timeout_s: float = Field(default=120.0, gt=0)
    analysis_expiry_cleanup_interval_s: float = Field(default=300.0, gt=0)
    analysis_creations_per_minute: int = Field(default=6, ge=1)
    api_requests_per_minute: int = Field(default=120, ge=1)
    max_analysis_result_bytes: int = Field(
        default=15 * 1024 * 1024,
        ge=1,
        le=15 * 1024 * 1024,
    )

    max_package_json_bytes: int = 256 * 1024
    max_lockfile_bytes: int = 5 * 1024 * 1024
    max_lockfile_packages: int = 4000
    max_direct_dependencies: int = 300
    max_package_name_length: int = 214
    max_spec_length: int = 256
    max_version_length: int = 64
    max_lockfile_path_length: int = 1024
    max_json_depth: int = 32

    osv_connect_timeout_s: float = 5.0
    osv_read_timeout_s: float = 20.0
    osv_concurrency: int = 4
    osv_max_retries: int = 2
    osv_max_response_bytes: int = 15 * 1024 * 1024
    osv_max_pages: int = 10

    @property
    def cors_origin_list(self) -> list[str]:
        return [
            origin.strip()
            for origin in self.cors_origins.split(",")
            if origin.strip()
        ]

    @property
    def max_analysis_request_bytes(self) -> int:
        """Bound JSON escaping while preserving the decoded manifest/lockfile caps."""
        return (
            6 * (self.max_package_json_bytes + self.max_lockfile_bytes)
            + 4096
        )


settings = Settings()
