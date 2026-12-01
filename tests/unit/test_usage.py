"""Tests for privacy-conscious token usage logging."""

import json
from pathlib import Path

from attack_agent.schemas import TokenUsage
from attack_agent.usage import UsageLogger


def test_usage_log_records_tokens_without_finding_contents(tmp_path: Path) -> None:
    path = tmp_path / "usage.jsonl"
    logger = UsageLogger(path)

    logger.record(
        run_id="run-id",
        finding_id="finding:private-host:private-process-guid",
        attempt=1,
        model="test-model",
        usage=TokenUsage(input_tokens=12, output_tokens=6),
    )

    record = json.loads(path.read_text(encoding="utf-8").strip())
    assert record["run_id"] == "run-id"
    assert record["finding_ref"] != "finding:private-host:private-process-guid"
    assert "private-host" not in path.read_text(encoding="utf-8")
    assert record["usage"] == {"input_tokens": 12, "output_tokens": 6}
