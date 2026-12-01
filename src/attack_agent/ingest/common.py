"""Shared deterministic Sysmon event normalization."""

import re
from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError

from attack_agent.schemas import Event

_HASH_SEPARATOR = re.compile(r"[;,]")


class IngestError(ValueError):
    """Raised when an input file contains unsupported or invalid event data."""


def normalize_event(
    values: dict[str, Any],
    *,
    source_file: str,
    record_index: int,
    event_uid: str | None = None,
) -> Event:
    """Normalize one flat Sysmon event while preserving its original values."""
    try:
        data = _casefold_keys(values)
        record_id_value = _first(data, "recordid", "eventrecordid")
        record_id = str(record_id_value) if record_id_value is not None else None
        effective_uid = (
            event_uid
            or f"{source_file}:{record_id if record_id is not None else record_index}"
        )
        process = _first(data, "image", "sourceimage", "processname")
        process_id = _integer(_first(data, "processid", "sourceprocessid"))
        process_guid = _first(data, "processguid", "sourceprocessguid")
        timestamp_value = _first(data, "utctime", "timestamp", "systemtime")
        host_value = _first(data, "computer", "hostname", "host")
        event_id_value = _first(data, "eventid", "event_id")
        hashes = _parse_hashes(_first(data, "hashes"))
        return Event(
            event_uid=effective_uid,
            record_id=record_id,
            record_index=record_index,
            source_file=source_file,
            timestamp=_parse_timestamp(timestamp_value),
            host=str(host_value or "").strip(),
            event_id=_integer(event_id_value),
            event_name=_string(_first(data, "eventname", "event_name")),
            process=_string(process),
            process_id=process_id,
            process_guid=_string(process_guid),
            parent_process=_string(_first(data, "parentimage", "parentprocess")),
            parent_process_id=_integer(_first(data, "parentprocessid")),
            parent_process_guid=_string(_first(data, "parentprocessguid")),
            command_line=_string(_first(data, "commandline", "command_line")),
            user=_string(_first(data, "user", "sourceuser")),
            hashes=hashes,
            source_ip=_string(_first(data, "sourceip")),
            source_port=_integer(_first(data, "sourceport")),
            destination_ip=_string(_first(data, "destinationip")),
            destination_port=_integer(_first(data, "destinationport")),
            protocol=_string(_first(data, "protocol")),
            raw_data=values,
        )
    except (ValidationError, TypeError, ValueError) as error:
        raise IngestError(
            f"invalid Sysmon event at {source_file} record {record_index}: {error}"
        ) from error


def _casefold_keys(values: dict[str, Any]) -> dict[str, Any]:
    return {str(key).casefold(): value for key, value in values.items()}


def _first(values: dict[str, Any], *keys: str) -> Any:
    return next(
        (values[key] for key in keys if values.get(key) is not None),
        None,
    )


def _integer(value: Any) -> int | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise TypeError("boolean value cannot be parsed as an integer")
    try:
        if isinstance(value, str):
            return int(value, 16) if value.casefold().startswith("0x") else int(value)
        return int(value)
    except (TypeError, ValueError) as error:
        raise ValueError(f"expected an integer, got {value!r}") from error


def _string(value: Any) -> str | None:
    if value is None:
        return None
    return str(value)


def _parse_timestamp(value: Any) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Sysmon event is missing its timestamp")
    normalized = value.strip().replace("Z", "+00:00")
    try:
        timestamp = datetime.fromisoformat(normalized)
    except ValueError as error:
        raise ValueError(f"invalid ISO-8601 timestamp {value!r}") from error
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=UTC)
    return timestamp.astimezone(UTC)


def _parse_hashes(value: Any) -> dict[str, str]:
    if value is None or value == "":
        return {}
    if isinstance(value, dict):
        return {str(name).upper(): str(digest) for name, digest in value.items()}
    if not isinstance(value, str):
        raise TypeError("Hashes must be a string or object")
    hashes = {}
    for item in _HASH_SEPARATOR.split(value):
        if not item.strip():
            continue
        if "=" not in item:
            raise ValueError(f"malformed hash entry {item!r}")
        name, digest = item.split("=", 1)
        if not name.strip() or not digest.strip():
            raise ValueError(f"malformed hash entry {item!r}")
        hashes[name.strip().upper()] = digest.strip()
    return hashes


def flatten_windows_event(event: dict[str, Any]) -> dict[str, Any]:
    """Flatten the common Windows Event JSON `System` and `EventData` shape."""
    event_node = event.get("Event", event)
    if not isinstance(event_node, dict):
        return event
    system = event_node.get("System", {})
    event_data = event_node.get("EventData", {})
    if not isinstance(system, dict) or not isinstance(event_data, dict):
        return event

    flattened: dict[str, Any] = {}
    provider = system.get("Provider")
    if isinstance(provider, dict) and provider.get("@Name") is not None:
        flattened["ProviderName"] = provider["@Name"]
    for output, system_key in (
        ("EventID", "EventID"),
        ("Computer", "Computer"),
        ("EventRecordID", "EventRecordID"),
    ):
        if system_key in system:
            flattened[output] = _windows_value(system[system_key])
    time_created = system.get("TimeCreated")
    if isinstance(time_created, dict):
        flattened["SystemTime"] = time_created.get("@SystemTime")

    entries = event_data.get("Data", [])
    if isinstance(entries, dict):
        entries = [entries]
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        name = entry.get("@Name")
        if isinstance(name, str):
            flattened[name] = _windows_value(entry)
    return flattened if flattened else event


def _windows_value(value: Any) -> Any:
    if isinstance(value, dict):
        if "#text" in value:
            return value["#text"]
        if "@Qualifiers" in value and "#text" in value:
            return value["#text"]
    return value
