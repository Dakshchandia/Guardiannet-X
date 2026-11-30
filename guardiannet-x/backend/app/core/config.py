"""GuardianNet X â€” Application Configuration (Pydantic v2 BaseSettings)."""
from functools import lru_cache
from typing import List
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # AI
    GEMINI_API_KEY: str = Field(default="", alias="GEMINI_API_KEY")
    GEMINI_MODEL:   str = Field(default="gemini-1.5-flash", alias="GEMINI_MODEL")

    # NVD
    NVD_API_KEY:    str = Field(default="", alias="NVD_API_KEY")
    NVD_BASE_URL:   str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    NVD_RATE_DELAY: float = 0.65   # seconds between unauthenticated requests

    # PostgreSQL
    DATABASE_URL: str = Field(
        default="postgresql+asyncpg://guardian:guardian_secret@postgres:5432/guardiannet",
        alias="DATABASE_URL",
    )

    # Neo4j
    NEO4J_URI:      str = Field(default="bolt://neo4j:7687",   alias="NEO4J_URI")
    NEO4J_USER:     str = Field(default="neo4j",               alias="NEO4J_USER")
    NEO4J_PASSWORD: str = Field(default="guardian_neo4j",      alias="NEO4J_PASSWORD")

    # Scan targets
    TARGET_SUBNETS: str = Field(
        default="172.28.1.0/24,172.28.2.0/24",
        alias="TARGET_SUBNETS",
    )

    # Compose project name (for network lookup)
    COMPOSE_PROJECT: str = "guardiannet-x"

    # Lab container names
    EXPOSED_WEB_CONTAINER: str = "exposed-web"
    INTERNAL_APP_CONTAINER: str = "internal-app"
    CRITICAL_DB_CONTAINER:  str = "critical-db"

    # Lab DB credentials (for verifier reconnect)
    LAB_DB_HOST: str = "critical-db"
    LAB_DB_PORT: int = 5432
    LAB_DB_NAME: str = "enterprise_vault"
    LAB_DB_USER: str = "vault_admin"
    LAB_DB_PASS: str = "admin123"

    @property
    def target_subnets_list(self) -> List[str]:
        return [s.strip() for s in self.TARGET_SUBNETS.split(",") if s.strip()]

    @field_validator("TARGET_SUBNETS")
    @classmethod
    def _subnets_in_lab_range(cls, v: str) -> str:
        for s in v.split(","):
            s = s.strip()
            if s and not s.startswith("172.28."):
                raise ValueError(
                    f"Subnet {s!r} is outside the allowed lab range 172.28.0.0/16"
                )
        return v

    def subnet_allowed(self, subnet: str) -> bool:
        return subnet.strip().startswith("172.28.")

    @property
    def cors_origins(self) -> List[str]:
        return [
            "http://localhost:5173",
            "http://localhost:3000",
            "http://frontend:5173",
            "http://company-portal:3000",
            "http://127.0.0.1:5173",
            "http://127.0.0.1:3000",
        ]


@lru_cache()
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
