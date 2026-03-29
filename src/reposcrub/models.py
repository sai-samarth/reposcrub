from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


class InputType(str, Enum):
    AUTO = "auto"
    FILE = "file"
    DIRECTORY = "directory"
    DIFF = "diff"


class OutputFormat(str, Enum):
    TEXT = "text"
    JSON = "json"


class FindingKind(str, Enum):
    SECRET = "secret"
    PII = "pii"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class RemediationPlan(BaseModel):
    summary: str
    replacement_preview: str | None = None
    safe_autofix: bool = False


class Finding(BaseModel):
    kind: FindingKind
    detector: str
    rule_id: str
    path: str
    line: int
    column: int = 1
    match: str = Field(description="Masked or sanitized finding preview")
    raw_value_present: bool = Field(default=False)
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    message: str
    remediation: RemediationPlan | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ScanStats(BaseModel):
    inputs_scanned: int = 0
    files_scanned: int = 0
    bytes_scanned: int = 0
    findings: int = 0


class ScanReport(BaseModel):
    root: str
    input_type: InputType
    findings: list[Finding]
    stats: ScanStats

    @property
    def finding_count(self) -> int:
        return len(self.findings)


class ScanTarget(BaseModel):
    path: Path
    display_path: str
    content: str
