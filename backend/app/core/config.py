from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_env: Literal["development", "test", "production"] = "production"
    database_url: str = "sqlite:///./expiry.db"
    jwt_secret: str = "dev-only-change-me"
    cors_origin: str = "http://localhost:5173"
    cors_origin_allowlist: str = ""
    access_token_expire_minutes: int = Field(default=30, ge=1, le=1440)
    auth_cookie_name: str = "expiry_session"
    csrf_cookie_name: str = "expiry_csrf"
    auth_cookie_secure: bool = True
    auth_cookie_samesite: Literal["lax", "strict", "none"] = "lax"
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "qwen3:1.7b"
    groq_api_key: SecretStr | None = None
    groq_model: str = "openai/gpt-oss-120b"
    product_detector_mode: Literal["ocr_first", "grounding_dino"] = "grounding_dino"
    product_detector_model: str = "IDEA-Research/grounding-dino-tiny"
    product_detector_revision: str = "a2bb814dd30d776dcf7e30523b00659f4f141c71"
    expiring_soon_days: int = Field(default=30, ge=0, le=365)
    product_image_directory: str = "data/product-images"

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @property
    def allowed_cors_origins(self) -> list[str]:
        configured = [
            origin.strip()
            for origin in self.cors_origin_allowlist.split(",")
            if origin.strip()
        ]
        return list(dict.fromkeys([self.cors_origin, *configured]))

    @model_validator(mode="after")
    def validate_auth_cookie_settings(self) -> "Settings":
        if self.auth_cookie_samesite == "none" and not self.auth_cookie_secure:
            raise ValueError("AUTH_COOKIE_SECURE must be true when SameSite is none")
        if self.app_env != "development" and (
            not self.jwt_secret.strip()
            or self.jwt_secret
            in {"dev-only-change-me", "replace-with-a-long-random-secret"}
        ):
            raise ValueError("JWT_SECRET must be configured outside development")
        if self.app_env == "production" and not self.auth_cookie_secure:
            raise ValueError("AUTH_COOKIE_SECURE must be true in production")
        if self.app_env == "production":
            if not _is_exact_origin(self.cors_origin, require_https=True):
                raise ValueError("CORS_ORIGIN must be an exact HTTPS origin in production")
            if any(
                not _is_exact_origin(origin, require_https=True)
                for origin in self.allowed_cors_origins[1:]
            ):
                raise ValueError(
                    "CORS_ORIGIN_ALLOWLIST must contain exact HTTPS origins without wildcards"
                )
        elif any(
            not _is_exact_origin(origin, require_https=False)
            for origin in self.allowed_cors_origins
        ):
            raise ValueError("CORS origins must be exact origins without wildcards")
        return self


def _is_exact_origin(value: str, *, require_https: bool) -> bool:
    if value != value.strip() or not value:
        return False
    try:
        origin = urlsplit(value)
        hostname = origin.hostname
        origin.port
    except ValueError:
        return False

    allowed_schemes = {"https"} if require_https else {"http", "https"}
    return (
        origin.scheme in allowed_schemes
        and bool(hostname)
        and origin.username is None
        and origin.password is None
        and "*" not in origin.netloc
        and not origin.path
        and not origin.query
        and not origin.fragment
        and "?" not in value
        and "#" not in value
    )


settings = Settings()

