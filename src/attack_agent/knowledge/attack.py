"""Load and normalize Enterprise ATT&CK techniques from a local STIX bundle."""

import json
import re
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

_ATTACK_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_DOMAIN = "enterprise-attack"


class AttackDataError(ValueError):
    """Raised when the local STIX file cannot provide valid ATT&CK techniques."""


class AttackTechnique(BaseModel):
    """A normalized ATT&CK technique used for indexing and retrieval."""

    model_config = ConfigDict(frozen=True)

    technique_id: str = Field(pattern=r"^T\d{4}(?:\.\d{3})?$")
    name: str
    tactics: list[str]
    description: str
    detection: str | None = None
    platforms: list[str]
    url: str | None = None

    def as_document(self) -> str:
        """Return searchable text without adding facts absent from the source."""
        sections = [
            f"ATT&CK technique: {self.technique_id} — {self.name}",
            "Tactics: {}".format(", ".join(self.tactics)),
            "Platforms: {}".format(", ".join(self.platforms)),
            f"Description: {self.description}",
        ]
        if self.detection:
            sections.append(f"Detection: {self.detection}")
        return "\n".join(sections)


def _external_attack_id(stix_object: dict[str, Any]) -> str | None:
    for reference in stix_object.get("external_references", []):
        if reference.get("source_name") == "mitre-attack":
            external_id = reference.get("external_id")
            if isinstance(external_id, str) and _ATTACK_ID.fullmatch(external_id):
                return external_id
    return None


def extract_techniques(stix_path: Path) -> list[AttackTechnique]:
    """Extract active Enterprise ATT&CK techniques from a local STIX bundle."""
    try:
        with stix_path.open(encoding="utf-8") as stix_file:
            bundle = json.load(stix_file)
    except OSError as error:
        raise AttackDataError(
            f"cannot read ATT&CK STIX file {stix_path}: {error}"
        ) from error
    except json.JSONDecodeError as error:
        raise AttackDataError(f"ATT&CK STIX file is invalid JSON: {error}") from error

    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        raise AttackDataError("ATT&CK STIX input must be a STIX bundle")
    objects = bundle.get("objects")
    if not isinstance(objects, list):
        raise AttackDataError("ATT&CK STIX bundle must contain an objects array")

    tactic_names = {
        item.get("x_mitre_shortname"): item.get("name")
        for item in objects
        if isinstance(item, dict)
        and item.get("type") == "x-mitre-tactic"
        and _DOMAIN in item.get("x_mitre_domains", [])
        and isinstance(item.get("x_mitre_shortname"), str)
        and isinstance(item.get("name"), str)
    }

    techniques = []
    seen_ids: set[str] = set()
    for item in objects:
        if (
            not isinstance(item, dict)
            or item.get("type") != "attack-pattern"
            or _DOMAIN not in item.get("x_mitre_domains", [])
            or item.get("revoked", False)
            or item.get("x_mitre_deprecated", False)
        ):
            continue

        technique_id = _external_attack_id(item)
        if technique_id is None:
            continue
        if technique_id in seen_ids:
            raise AttackDataError(
                f"ATT&CK STIX bundle contains duplicate technique ID {technique_id}"
            )
        seen_ids.add(technique_id)

        phases = item.get("kill_chain_phases", [])
        tactics = sorted(
            {
                tactic_names[phase["phase_name"]]
                for phase in phases
                if isinstance(phase, dict)
                and phase.get("kill_chain_name") == "mitre-attack"
                and phase.get("phase_name") in tactic_names
            }
        )
        techniques.append(
            AttackTechnique(
                technique_id=technique_id,
                name=item.get("name", ""),
                tactics=tactics,
                description=item.get("description", ""),
                detection=item.get("x_mitre_detection"),
                platforms=item.get("x_mitre_platforms", []),
                url=next(
                    (
                        reference["url"]
                        for reference in item.get("external_references", [])
                        if reference.get("source_name") == "mitre-attack"
                        and isinstance(reference.get("url"), str)
                    ),
                    None,
                ),
            )
        )

    if not techniques:
        raise AttackDataError(
            f"no active Enterprise ATT&CK techniques found in {stix_path}"
        )
    return sorted(techniques, key=lambda technique: technique.technique_id)
