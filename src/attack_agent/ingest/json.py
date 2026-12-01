"""Sysmon JSON and JSON Lines readers."""

import json
from pathlib import Path
from typing import Any

from attack_agent.ingest.common import (
    IngestError,
    flatten_windows_event,
    normalize_event,
)
from attack_agent.schemas import Event

_WRAPPER_KEYS = ("Events", "Records", "events", "records")


def load_sysmon_json(path: Path) -> list[Event]:
    """Load Sysmon events from a JSON array, object, wrapper, or JSON Lines file."""
    path = Path(path)
    try:
        content = path.read_text(encoding="utf-8-sig")
    except OSError as error:
        raise IngestError(f"cannot read Sysmon input {path}: {error}") from error
    return parse_sysmon_json(content, source_file=path.name)


def parse_sysmon_json(content: str, *, source_file: str = "<memory>") -> list[Event]:
    """Parse Sysmon JSON text deterministically, including JSON Lines."""
    if not content.strip():
        raise IngestError(f"Sysmon input {source_file} is empty")
    try:
        decoded = json.loads(content)
    except json.JSONDecodeError:
        decoded = _decode_json_lines(content, source_file)

    records = _extract_records(decoded, source_file)
    if not records:
        raise IngestError(f"Sysmon input {source_file} contains no events")

    events = []
    for index, record in enumerate(records, start=1):
        if not isinstance(record, dict):
            raise IngestError(
                f"Sysmon input {source_file} record {index} must be a JSON object"
            )
        flattened = flatten_windows_event(record)
        provider_name = flattened.pop("ProviderName", None)
        if provider_name is not None and "sysmon" not in str(provider_name).casefold():
            raise IngestError(
                f"unsupported event provider {provider_name!r} at {source_file} record {index}"
            )
        normalized_record = _merge_flattened(flattened, record)
        events.append(
            normalize_event(
                normalized_record,
                source_file=source_file,
                record_index=index,
            )
        )
    return events


def _decode_json_lines(content: str, source_file: str) -> list[Any]:
    records = []
    for line_number, line in enumerate(content.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError as error:
            raise IngestError(
                f"invalid JSON in {source_file} line {line_number}: {error}"
            ) from error
    return records


def _extract_records(decoded: Any, source_file: str) -> list[Any]:
    if isinstance(decoded, list):
        return decoded
    if not isinstance(decoded, dict):
        raise IngestError(f"Sysmon input {source_file} must contain an object or array")
    for key in _WRAPPER_KEYS:
        if key in decoded:
            records = decoded[key]
            if not isinstance(records, list):
                raise IngestError(
                    f"Sysmon input {source_file} wrapper {key} must contain an array"
                )
            return records
    return [decoded]


def _merge_flattened(
    flattened: dict[str, Any], original: dict[str, Any]
) -> dict[str, Any]:
    if flattened is original:
        return original
    merged = dict(original)
    merged.update(flattened)
    return merged
