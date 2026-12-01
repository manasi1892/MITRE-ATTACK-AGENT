"""Human-readable rendering for analysis reports."""

from attack_agent.schemas import AnalysisReport, Event


def format_text_report(report: AnalysisReport) -> str:
    """Render a concise, evidence-oriented text report."""
    lines = [
        "Sysmon ATT&CK Analysis",
        "=" * 22,
        f"Input: {report.input_file} ({report.input_format})",
        f"Generated: {report.generated_at.isoformat()}",
        f"Events analyzed: {report.events_analyzed}",
        f"Analysis mode: {report.analysis_mode}",
        (
            "Token usage: "
            f"{report.token_usage.input_tokens} input / "
            f"{report.token_usage.output_tokens} output"
        ),
        f"Findings: {len(report.findings)}",
        "",
    ]

    if not report.findings:
        lines.append("No suspicious findings.")
        return "\n".join(lines) + "\n"

    for index, analysis in enumerate(report.findings, start=1):
        finding = analysis.finding
        lines.extend(
            [
                f"Finding {index}: {finding.severity.upper()} — {finding.host}",
                "-" * 60,
                f"Assessment: {analysis.assessment.replace('_', ' ')}",
                f"Summary: {analysis.summary}",
                "Matched rules:",
            ]
        )
        lines.extend(
            f"  - {match.title} [{match.rule_id}] — event {match.event_uid}"
            for match in finding.matches
        )

        if analysis.mappings:
            lines.append("ATT&CK mappings:")
            for mapping in analysis.mappings:
                tactics = ", ".join(mapping.tactics) or "not specified"
                lines.extend(
                    [
                        (
                            f"  - {mapping.technique_id} {mapping.name} "
                            f"({mapping.confidence} confidence)"
                        ),
                        f"    Tactics: {tactics}",
                        (
                            "    Verification: "
                            f"{mapping.verification_status.replace('_', ' ')}"
                        ),
                        f"    Rationale: {mapping.rationale}",
                        "    Evidence: " + ", ".join(mapping.evidence_event_uids),
                    ]
                )
                if mapping.url:
                    lines.append(f"    ATT&CK: {mapping.url}")
                lines.extend(
                    f"    Warning: {warning}"
                    for warning in mapping.verification_warnings
                )
        else:
            lines.append("ATT&CK mappings: none")

        lines.append("Evidence events:")
        lines.extend(_format_event(event) for event in finding.evidence)

        if analysis.next_steps:
            lines.append("Recommended next steps:")
            lines.extend(f"  - {step}" for step in analysis.next_steps)
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _format_event(event: Event) -> str:
    details = [
        f"  - {event.event_uid}: {event.timestamp.isoformat()}",
        f"    Event: {event.event_name or 'Sysmon event'} (ID {event.event_id})",
    ]
    if event.process:
        details.append(f"    Process: {event.process}")
    if event.parent_process:
        details.append(f"    Parent: {event.parent_process}")
    if event.command_line:
        details.append(f"    Command line: {event.command_line}")

    target_image = _raw_value(event, "TargetImage")
    if target_image:
        details.append(f"    Target image: {target_image}")
    target_object = _raw_value(event, "TargetObject")
    if target_object:
        details.append(f"    Target object: {target_object}")
    target_filename = _raw_value(event, "TargetFilename")
    if target_filename:
        details.append(f"    Target file: {target_filename}")
    if event.destination_ip:
        destination = event.destination_ip
        if event.destination_port is not None:
            destination += f":{event.destination_port}"
        details.append(f"    Destination: {destination}")
    return "\n".join(details)


def _raw_value(event: Event, field_name: str) -> str | None:
    for key, value in event.raw_data.items():
        if str(key).casefold() == field_name.casefold() and value:
            return str(value)
    return None
