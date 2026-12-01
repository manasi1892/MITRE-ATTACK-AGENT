"""Append-only logging of model token counts without logging prompt contents."""

import hashlib
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel

from attack_agent.schemas import TokenUsage


class UsageRecord(BaseModel):
    """Token counts for one model response attempt."""

    run_id: str
    finding_ref: str
    attempt: int
    model: str
    recorded_at: datetime
    usage: TokenUsage


class UsageLogError(OSError):
    """Raised when token usage cannot be persisted to the configured path."""


class UsageLogger:
    """Write one JSON Lines usage record per model response."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def record(
        self,
        *,
        run_id: str,
        finding_id: str,
        attempt: int,
        model: str,
        usage: TokenUsage,
    ) -> None:
        record = UsageRecord(
            run_id=run_id,
            finding_ref=hashlib.sha256(finding_id.encode("utf-8")).hexdigest()[:16],
            attempt=attempt,
            model=model,
            recorded_at=datetime.now(UTC),
            usage=usage,
        )
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as usage_file:
                usage_file.write(record.model_dump_json() + "\n")
        except OSError as error:
            raise UsageLogError(
                f"could not write token usage log {self.path}: {error}"
            ) from error
