"""Command-line entry points for analysis and labeled evaluation."""

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from attack_agent.agent import AgentError
from attack_agent.config import Settings
from attack_agent.detect import DetectionError
from attack_agent.eval.run import EvaluationError, evaluate_manifest, write_report
from attack_agent.ingest import IngestError
from attack_agent.knowledge.attack import AttackDataError
from attack_agent.knowledge.retrieval import KnowledgeBaseError
from attack_agent.pipeline import PipelineError, analyze_path
from attack_agent.reporting import format_text_report
from attack_agent.usage import UsageLogError

_USER_ERRORS = (
    AgentError,
    AttackDataError,
    DetectionError,
    EvaluationError,
    IngestError,
    KnowledgeBaseError,
    OSError,
    PipelineError,
    UsageLogError,
)


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI parser."""
    parser = argparse.ArgumentParser(
        prog="attack-agent",
        description="Analyze Sysmon logs and map evidence to MITRE ATT&CK.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    analyze = commands.add_parser("analyze", help="analyze one Sysmon log file")
    analyze.add_argument("path", type=Path, help="Sysmon JSON, JSONL, or EVTX file")
    analyze.add_argument(
        "--output",
        type=Path,
        default=Path("findings.json"),
        help="write report here, or '-' for stdout (default: findings.json)",
    )
    analyze.add_argument(
        "--format",
        choices=("json", "text"),
        default="json",
        help="report format (default: json)",
    )
    analyze.add_argument(
        "--deterministic-only",
        action="store_true",
        help="skip Groq and return unverified heuristic candidates",
    )
    analyze.add_argument(
        "--usage-log",
        type=Path,
        default=None,
        help="override the configured token usage log path",
    )

    evaluate = commands.add_parser(
        "evaluate", help="evaluate predictions against a labeled JSON Lines manifest"
    )
    evaluate.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="JSONL file-to-expected-techniques manifest",
    )
    evaluate.add_argument(
        "--output",
        type=Path,
        default=Path("eval-results.md"),
        help="write measured Markdown metrics here",
    )
    evaluation_mode = evaluate.add_mutually_exclusive_group()
    evaluation_mode.add_argument(
        "--deterministic-only",
        action="store_true",
        help="evaluate the heuristic candidate baseline without Groq",
    )
    evaluation_mode.add_argument(
        "--compare-modes",
        action="store_true",
        help=(
            "evaluate deterministic-only and Groq-assisted modes; may make "
            "Groq API requests and incur costs"
        ),
    )
    evaluate.add_argument(
        "--usage-log",
        type=Path,
        default=None,
        help="override the configured token usage log path",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the selected CLI command and return a process exit status."""
    parser = build_parser()
    arguments = parser.parse_args(argv)
    settings = Settings.from_env()
    try:
        if arguments.command == "analyze":
            report = analyze_path(
                arguments.path,
                settings=settings,
                deterministic_only=arguments.deterministic_only,
                usage_log_path=arguments.usage_log,
            )
            output = (
                report.model_dump_json(indent=2)
                if arguments.format == "json"
                else format_text_report(report)
            )
            if str(arguments.output) == "-":
                print(output)
            else:
                arguments.output.parent.mkdir(parents=True, exist_ok=True)
                arguments.output.write_text(output + "\n", encoding="utf-8")
            return 0

        report = evaluate_manifest(
            arguments.manifest,
            settings=settings,
            deterministic_only=arguments.deterministic_only,
            compare_modes=arguments.compare_modes,
            analysis_runner=lambda path, **kwargs: analyze_path(
                path,
                usage_log_path=arguments.usage_log,
                **kwargs,
            ),
        )
        write_report(report, arguments.output)
        print(
            f"Evaluated {report.samples_evaluated} labeled samples; "
            f"wrote {arguments.output}."
        )
        if not report.meets_minimum_samples:
            print(
                "Warning: fewer than the required 10 labeled samples were evaluated.",
                file=sys.stderr,
            )
        return 0
    except _USER_ERRORS as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
