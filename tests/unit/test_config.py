"""Tests for environment-backed application configuration."""

from pathlib import Path

from attack_agent.config import Settings


def test_settings_load_environment_values() -> None:
    settings = Settings.from_env(
        {
            "GROQ_API_KEY": "test-key",
            "GROQ_MODEL": "test-model",
            "ATTACK_STIX_PATH": "/tmp/enterprise-attack.json",
            "CHROMA_PATH": "/tmp/chroma",
        }
    )

    assert settings.groq_api_key == "test-key"
    assert settings.groq_model == "test-model"
    assert settings.attack_stix_path == Path("/tmp/enterprise-attack.json")
    assert settings.chroma_path == Path("/tmp/chroma")


def test_settings_use_defaults_and_treat_empty_key_as_missing() -> None:
    settings = Settings.from_env({"GROQ_API_KEY": ""})

    assert settings.groq_api_key is None
    assert settings.groq_model == "llama-3.3-70b-versatile"
    assert settings.attack_stix_path == Path("data/attack/enterprise-attack.json")
    assert settings.chroma_path == Path("data/chroma")
