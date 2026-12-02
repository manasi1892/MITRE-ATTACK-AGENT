"""Streamlit interface for the Sysmon ATT&CK analysis agent."""

import hashlib
import os
import tempfile
from pathlib import Path

import streamlit as st

from attack_agent.agent import AgentError
from attack_agent.config import Settings
from attack_agent.detect import DetectionError
from attack_agent.ingest import IngestError
from attack_agent.knowledge.attack import AttackDataError
from attack_agent.knowledge.retrieval import KnowledgeBaseError
from attack_agent.pipeline import PipelineError, analyze_path
from attack_agent.reporting import format_text_report
from attack_agent.schemas import AnalysisReport
from attack_agent.usage import UsageLogError

SUPPORTED_EXTENSIONS = ("json", "jsonl", "ndjson", "evtx")
MAX_UPLOAD_BYTES = 50 * 1024 * 1024
ANALYSIS_ERRORS = (
    AgentError,
    AttackDataError,
    DetectionError,
    IngestError,
    KnowledgeBaseError,
    OSError,
    PipelineError,
    UsageLogError,
)

st.set_page_config(
    page_title="ATT&CK Log Analyzer",
    page_icon="🛡️",
    layout="wide",
)


def _analyze_upload(
    filename: str,
    content: bytes,
    *,
    deterministic_only: bool,
) -> AnalysisReport:
    """Run the existing pipeline on an uploaded file and remove its temp copy."""
    suffix = Path(filename).suffix.casefold()
    if suffix not in {f".{extension}" for extension in SUPPORTED_EXTENSIONS}:
        raise PipelineError(
            "Unsupported file type. Upload Sysmon JSON, JSONL, NDJSON, or EVTX."
        )
    if len(content) > MAX_UPLOAD_BYTES:
        raise PipelineError("File is too large; the maximum upload size is 50 MB.")

    settings = Settings.from_env()
    with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as temporary_file:
        temporary_path = Path(temporary_file.name)
        temporary_file.write(content)
    try:
        report = analyze_path(
            temporary_path,
            settings=settings,
            deterministic_only=deterministic_only,
        )
    finally:
        temporary_path.unlink(missing_ok=True)

    display_filename = Path(filename).name

    def restore_uid(event_uid: str) -> str:
        return event_uid.replace(temporary_path.name, display_filename, 1)

    findings = []
    for analysis in report.findings:
        evidence = [
            event.model_copy(
                update={
                    "event_uid": restore_uid(event.event_uid),
                    "source_file": display_filename,
                }
            )
            for event in analysis.finding.evidence
        ]
        uid_map = {
            event.event_uid: restore_uid(event.event_uid)
            for event in analysis.finding.evidence
        }
        finding = analysis.finding.model_copy(
            update={
                "evidence": evidence,
                "matches": [
                    match.model_copy(
                        update={
                            "event_uid": uid_map.get(match.event_uid, match.event_uid)
                        }
                    )
                    for match in analysis.finding.matches
                ],
            }
        )
        mappings = [
            mapping.model_copy(
                update={
                    "evidence_event_uids": [
                        uid_map.get(event_uid, event_uid)
                        for event_uid in mapping.evidence_event_uids
                    ]
                }
            )
            for mapping in analysis.mappings
        ]
        findings.append(
            analysis.model_copy(update={"finding": finding, "mappings": mappings})
        )

    return report.model_copy(
        update={"input_file": display_filename, "findings": findings}
    )


def _render_report(report: AnalysisReport) -> None:
    """Render summary metrics, mappings, evidence, and report downloads."""
    high_findings = sum(
        analysis.finding.severity.casefold() == "high" for analysis in report.findings
    )
    technique_count = len(
        {
            mapping.technique_id
            for analysis in report.findings
            for mapping in analysis.mappings
        }
    )
    first, second, third, fourth = st.columns(4)
    first.metric("Events analyzed", report.events_analyzed)
    second.metric("Findings", len(report.findings))
    third.metric("High severity", high_findings)
    fourth.metric("ATT&CK techniques", technique_count)

    st.caption(
        f"Input: `{report.input_file}` · Format: {report.input_format.upper()} · "
        f"Mode: {report.analysis_mode.replace('_', ' ').title()} · "
        f"Generated: {report.generated_at.strftime('%Y-%m-%d %H:%M UTC')}"
    )
    if report.analysis_mode == "deterministic_only":
        st.info(
            "Rule-based candidates are unverified leads, not confirmed ATT&CK mappings."
        )
    else:
        st.caption(
            "LLM input uses best-effort redaction. Treat uploaded logs and reports "
            "as sensitive."
        )

    if not report.findings:
        st.success("No suspicious findings were produced for this log.")
    else:
        st.subheader("Findings")
        for index, analysis in enumerate(report.findings, start=1):
            finding = analysis.finding
            with st.container(border=True):
                title, severity = st.columns([5, 1])
                title.markdown(f"#### Finding {index} · {finding.host}")
                severity.markdown(f"**{finding.severity.upper()}**")
                st.write(analysis.summary)
                st.caption(
                    f"{analysis.assessment.replace('_', ' ').title()} · "
                    f"{len(finding.evidence)} evidence events · "
                    f"{len(finding.matches)} matched rules"
                )

                with st.expander("ATT&CK mappings", expanded=True):
                    if not analysis.mappings:
                        st.write("No technique mapping was returned.")
                    for mapping in analysis.mappings:
                        st.markdown(
                            f"**[{mapping.technique_id} — {mapping.name}]"
                            f"({mapping.url or 'https://attack.mitre.org/'})**"
                        )
                        st.caption(
                            f"Tactics: {', '.join(mapping.tactics) or 'Not specified'}"
                            f" · Confidence: {mapping.confidence.title()}"
                            f" · Verification: "
                            f"{mapping.verification_status.replace('_', ' ')}"
                        )
                        st.write(mapping.rationale)
                        if mapping.evidence_event_uids:
                            st.caption(
                                "Cited events: "
                                + ", ".join(mapping.evidence_event_uids)
                            )
                        for warning in mapping.verification_warnings:
                            st.warning(warning)

                with st.expander("Matched detection rules"):
                    for match in finding.matches:
                        st.markdown(f"**{match.title}** (`{match.rule_id}`)")
                        st.write(match.description)

                with st.expander("Evidence events"):
                    st.dataframe(
                        [
                            {
                                "Event ID": event.event_id,
                                "Event": event.event_name or "Sysmon event",
                                "Timestamp": event.timestamp.isoformat(),
                                "Process": event.process or "",
                                "Parent process": event.parent_process or "",
                                "Command line": event.command_line or "",
                                "Event UID": event.event_uid,
                            }
                            for event in finding.evidence
                        ],
                        hide_index=True,
                        use_container_width=True,
                    )

                if analysis.next_steps:
                    st.markdown("**Suggested next steps**")
                    for step in analysis.next_steps:
                        st.markdown(f"- {step}")

    st.subheader("Export")
    json_report = report.model_dump_json(indent=2)
    text_report = format_text_report(report)
    json_column, text_column = st.columns(2)
    json_column.download_button(
        "Download JSON report",
        data=json_report,
        file_name="attack-analysis-report.json",
        mime="application/json",
        use_container_width=True,
    )
    text_column.download_button(
        "Download readable report",
        data=text_report,
        file_name="attack-analysis-report.txt",
        mime="text/plain",
        use_container_width=True,
    )


def main() -> None:
    st.title("🛡️ ATT&CK Log Analyzer")
    st.markdown(
        "Investigate Sysmon logs with deterministic detection, evidence-linked "
        "MITRE ATT&CK mappings, and analyst-readable reports."
    )

    with st.sidebar:
        st.header("Analysis setup")
        mode = st.radio(
            "Analysis mode",
            ("Deterministic · local only", "Groq-assisted · LLM"),
            help=(
                "Local mode makes no model request. Groq mode sends best-effort "
                "redacted finding evidence to the configured Groq model."
            ),
        )
        deterministic_only = mode.startswith("Deterministic")
        st.divider()
        st.markdown("**Input formats**")
        st.caption("Sysmon JSON, JSONL, NDJSON, or EVTX · Maximum 50 MB")
        st.markdown("**ATT&CK knowledge**")
        st.caption(
            "Enterprise ATT&CK STIX and Chroma paths follow environment settings."
        )
        st.session_state.setdefault("uploader_generation", 0)
        if st.button("Clear uploaded file and results", use_container_width=True):
            st.session_state.pop("analysis_report", None)
            st.session_state.pop("analysis_result_key", None)
            st.session_state["uploader_generation"] += 1
            st.rerun()

    uploaded_file = st.file_uploader(
        "Upload a Sysmon log",
        type=list(SUPPORTED_EXTENSIONS),
        key=f"sysmon_upload_{st.session_state['uploader_generation']}",
        help=(
            "A temporary processing copy is removed after analysis. Streamlit keeps "
            "the upload in session memory until you clear it or the session ends."
        ),
    )

    if deterministic_only:
        st.info("Deterministic mode runs locally and does not send log data to an LLM.")
    else:
        st.warning(
            "Groq mode sends best-effort redacted finding evidence to Groq. "
            "Redaction is not guaranteed to remove all sensitive text."
        )
        if not os.environ.get("GROQ_API_KEY", "").strip():
            st.error(
                "GROQ_API_KEY is not configured in the app environment. "
                "Set it before starting Streamlit to use Groq mode."
            )

    current_result_key = None
    if uploaded_file is not None:
        uploaded_content = uploaded_file.getvalue()
        current_result_key = (
            Path(uploaded_file.name).name,
            hashlib.sha256(uploaded_content).hexdigest(),
            deterministic_only,
        )
        file_size = len(uploaded_content)
        st.caption(f"Selected: {uploaded_file.name} · {file_size / 1024:.1f} KB")
        api_key_configured = bool(os.environ.get("GROQ_API_KEY", "").strip())
        if st.button(
            "Analyze log",
            type="primary",
            use_container_width=True,
            disabled=not deterministic_only and not api_key_configured,
        ):
            st.session_state.pop("analysis_report", None)
            st.session_state.pop("analysis_result_key", None)
            try:
                with st.spinner("Parsing events and building findings..."):
                    report = _analyze_upload(
                        uploaded_file.name,
                        uploaded_content,
                        deterministic_only=deterministic_only,
                    )
                st.session_state["analysis_report"] = report
                st.session_state["analysis_result_key"] = current_result_key
            except ANALYSIS_ERRORS as error:
                st.error(f"Analysis could not be completed: {error}")

    report = st.session_state.get("analysis_report")
    if (
        report is not None
        and current_result_key is not None
        and st.session_state.get("analysis_result_key") == current_result_key
    ):
        st.divider()
        _render_report(report)

    st.divider()
    st.caption(
        "Research aid only — findings and ATT&CK mappings require analyst review. "
        "Do not upload logs unless you are authorized to process them. Clear the "
        "upload when finished; downloaded reports may contain sensitive event data."
    )


if __name__ == "__main__":
    main()
