"""Environment-backed application configuration."""

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    """Configuration loaded from process environment variables."""

    groq_api_key: str | None
    groq_model: str
    attack_stix_path: Path
    chroma_path: Path
    usage_log_path: Path

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "Settings":
        """Create settings from the given environment or the process environment."""
        values = os.environ if environ is None else environ
        api_key = values.get("GROQ_API_KEY", "").strip()
        return cls(
            groq_api_key=api_key or None,
            groq_model=values.get("GROQ_MODEL", "llama-3.3-70b-versatile").strip(),
            attack_stix_path=Path(
                values.get("ATTACK_STIX_PATH", "data/attack/enterprise-attack.json")
            ),
            chroma_path=Path(values.get("CHROMA_PATH", "data/chroma")),
            usage_log_path=Path(values.get("USAGE_LOG_PATH", "data/usage.jsonl")),
        )
