from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    # Required: Settings() fails at import so the API never starts unauthenticated.
    golek_api_token: str = Field(min_length=16)
    # First admin account, created once when the users table is empty.
    golek_admin_username: str = Field(default="admin", min_length=3, max_length=80)
    golek_admin_password: str | None = Field(default=None, min_length=12)

    # Scheduled hunts. The in-process scheduler is opt-in; external cron can call
    # POST /schedules/tick instead. The Elasticsearch connection is optional and is
    # only used for queries whose platform is Elastic/Elasticsearch.
    golek_scheduler_enabled: bool = False
    golek_scheduler_interval_seconds: int = Field(default=60, ge=5, le=3600)
    # Database lease used to coordinate /schedules/tick across API replicas. A
    # crashed replica's lease expires after this many seconds.
    golek_scheduler_lease_seconds: int = Field(default=300, ge=10, le=3600)
    golek_elastic_url: str | None = None
    golek_elastic_allowed_hosts: str = ""
    golek_elastic_api_key: str | None = None
    golek_elastic_index: str = "*"
    golek_elastic_timestamp_field: str = "@timestamp"
    golek_elastic_timeout_seconds: float = Field(default=10.0, ge=0.1, le=30.0)
    golek_elastic_max_results: int = Field(default=100, ge=1, le=1000)
    golek_elastic_max_response_bytes: int = Field(default=5_000_000, ge=1024, le=20_000_000)
    golek_elastic_max_queries_per_run: int = Field(default=10, ge=1, le=50)
    golek_elastic_max_query_chars: int = Field(default=10_000, ge=1, le=50_000)

    # Second SIEM adapter: Splunk search API. Optional; queries whose platform is
    # Splunk/SPL run only when GOLEK_SPLUNK_URL is configured.
    golek_splunk_url: str | None = None
    golek_splunk_allowed_hosts: str = ""
    golek_splunk_token: str | None = None
    golek_splunk_timeout_seconds: float = Field(default=10.0, ge=0.1, le=30.0)
    golek_splunk_max_results: int = Field(default=100, ge=1, le=1000)
    golek_splunk_max_response_bytes: int = Field(default=5_000_000, ge=1024, le=20_000_000)
    golek_splunk_max_queries_per_run: int = Field(default=10, ge=1, le=50)
    golek_splunk_max_query_chars: int = Field(default=10_000, ge=1, le=50_000)

    # Optional dedicated bearer token for the ThreatDock case handoff receiver. When
    # set, ThreatDock can deliver with this analyst-scoped token instead of the shared
    # admin token. The shared token and analyst/admin user tokens remain accepted.
    golek_threatdock_handoff_token: str | None = Field(default=None, min_length=16)

    @field_validator("golek_admin_password", mode="before")
    @classmethod
    def _empty_password_means_unset(cls, value: object) -> object:
        # Compose passes the variable through even when .env leaves it blank.
        return None if isinstance(value, str) and not value.strip() else value

    @field_validator(
        "golek_elastic_url",
        "golek_elastic_api_key",
        "golek_splunk_url",
        "golek_splunk_token",
        "golek_threatdock_handoff_token",
        mode="before",
    )
    @classmethod
    def _empty_optional_means_unset(cls, value: object) -> object:
        # Compose passes empty variables through when .env leaves them blank.
        return None if isinstance(value, str) and not value.strip() else value

    database_url: str = "sqlite:///./golekthreat.db"
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def elastic_allowed_host_list(self) -> list[str]:
        return [
            host.strip() for host in self.golek_elastic_allowed_hosts.split(",") if host.strip()
        ]

    @property
    def splunk_allowed_host_list(self) -> list[str]:
        return [
            host.strip() for host in self.golek_splunk_allowed_hosts.split(",") if host.strip()
        ]


settings = Settings()
