"""Sysmon EVTX reader using python-evtx."""

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from Evtx.Evtx import Evtx

from attack_agent.ingest.common import IngestError, normalize_event
from attack_agent.schemas import Event


def load_sysmon_evtx(path: Path) -> list[Event]:
    """Read Sysmon records from an EVTX file and normalize their XML fields."""
    path = Path(path)
    events = []
    try:
        with Evtx(str(path)) as log:
            for record_index, record in enumerate(log.records(), start=1):
                try:
                    values = _parse_event_xml(record.xml())
                    events.append(
                        normalize_event(
                            values,
                            source_file=path.name,
                            record_index=record_index,
                            event_uid=f"{path.name}:{record.record_num()}",
                        )
                    )
                except (ET.ParseError, IngestError, ValueError) as error:
                    raise IngestError(
                        f"invalid Sysmon EVTX record {record_index} in {path}: {error}"
                    ) from error
    except IngestError:
        raise
    except (OSError, ValueError, RuntimeError) as error:
        raise IngestError(f"cannot read Sysmon EVTX {path}: {error}") from error
    if not events:
        raise IngestError(f"Sysmon EVTX {path} contains no records")
    return events


def _parse_event_xml(xml_content: str) -> dict[str, Any]:
    root = ET.fromstring(xml_content)
    system = next(
        (child for child in root if _local_name(child.tag) == "System"),
        None,
    )
    event_data = next(
        (child for child in root if _local_name(child.tag) == "EventData"),
        None,
    )
    if system is None:
        raise ValueError("event XML is missing System")

    values: dict[str, Any] = {}
    for child in system:
        name = _local_name(child.tag)
        if name == "Provider":
            provider = child.attrib.get("Name")
            if provider and "sysmon" not in provider.casefold():
                raise ValueError(f"event provider {provider!r} is not Sysmon")
        elif name == "TimeCreated":
            values["UtcTime"] = child.attrib.get("SystemTime")
        elif name == "EventID" or name in {"Computer", "EventRecordID"}:
            values[name] = child.text

    if event_data is not None:
        for data_node in event_data:
            if _local_name(data_node.tag) != "Data":
                continue
            field_name = data_node.attrib.get("Name")
            if field_name:
                values[field_name] = data_node.text or ""

    return values


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]
