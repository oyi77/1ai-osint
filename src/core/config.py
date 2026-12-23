"""Centralized configuration via Pydantic Settings."""

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables and .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # OmniRoute AI Gateway
    omniroute_base_url: str = "http://localhost:3000/v1"
    omniroute_api_key: str = ""

    # OpenAI (direct fallback)
    openai_api_key: str = ""
    openai_base_url: str = "https://api.openai.com/v1"

    # Breach / Leak data sources
    hibp_api_key: str = ""
    shodan_api_key: str = ""
    censys_api_key: str = ""
    virustotal_api_key: str = ""
    abuseipdb_api_key: str = ""
    whoisxml_api_key: str = ""
    chiasmodon_token: str = ""
    dehashed_api_key: str = ""
    scylla_api_key: str = ""
    leakcheck_api_key: str = ""
    breachdirectory_api_key: str = ""
    snusbase_api_key: str = ""
    intelx_api_key: str = ""
    leakosint_api_key: str = ""

    # GitHub
    github_token: str = ""

    # ZKIT
    zkit_salt: str = ""

    # Telegram alerts
    telegram_bot_token: str | None = None
    telegram_chat_id: str | None = None

    # Webhook alerts
    webhook_url: str | None = None

    # Scanner settings
    scanner_workers: int = 20
    scanner_mode: str = "targeted"

    # 0-API mode — exclude sources that require API keys, prioritize RE transports
    no_api: bool = False

    # Database
    db_type: str = "sqlite"  # "sqlite" or "postgres"
    db_path: str = "1ai-osint.db"  # SQLite path
    db_host: str = "localhost"
    db_port: int = 5432
    db_name: str = "osint"
    db_user: str = "osint"
    db_password: str = ""

    # Application settings
    log_level: str = "INFO"
    cache_dir: str = ".osint_cache"
    rate_limit_file: str = ".osint_rate_limit.json"
    audit_log_path: str = ".osint_audit.jsonl"

    # API server
    api_cors_origins: str = ""  # Comma-separated allowed CORS origins; empty = dev defaults
    api_jobs_dir: str = ""  # Job persistence dir; empty = <project_root>/state/jobs

    @property
    def project_root(self) -> Path:
        """Return the project root directory (repo root containing pyproject.toml)."""
        return Path(__file__).resolve().parents[2]

    @property
    def cache_path(self) -> Path:
        """Return the cache directory path."""
        path = Path(self.cache_dir)
        if not path.is_absolute():
            path = self.project_root / path
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def effective_openai_base_url(self) -> str:
        """Return OmniRoute base URL if configured, else direct OpenAI."""
        if self.omniroute_api_key or self.omniroute_base_url != "http://localhost:3000/v1":
            return self.omniroute_base_url
        return self.openai_base_url

    @property
    def effective_openai_api_key(self) -> str:
        """Return OmniRoute API key if configured, else direct OpenAI key."""
        if self.omniroute_api_key:
            return self.omniroute_api_key
        return self.openai_api_key


# Singleton settings instance
settings = Settings()
