from __future__ import annotations

import re
from pathlib import Path

from reposcrub.masking import looks_like_placeholder, mask_value, sanitize_inline_secret
from reposcrub.models import Finding, FindingKind, RemediationPlan, ScanTarget, Severity

SECRET_ASSIGNMENT_RE = re.compile(
    r"(?P<key>(?:api[_-]?key|token|secret|password|passwd|pwd|client[_-]?secret|private[_-]?key|access[_-]?key))\s*[:=]\s*(?P<value>[^\s#]+)",
    re.IGNORECASE,
)
ENV_EXPORT_RE = re.compile(
    r"^(?:export\s+)?(?P<key>[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|CLIENT_SECRET|ACCESS_KEY)[A-Z0-9_]*)=(?P<value>.+)$"
)
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(r"\b(?:\+?\d{1,3}[\s-]?)?(?:\(?\d{3}\)?[\s-]?)?\d{3}[\s-]?\d{4}\b")

TEXT_EXTENSIONS = {
    ".env", ".txt", ".md", ".py", ".js", ".ts", ".tsx", ".jsx", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".sh", ".bash", ".zsh", ".properties", ".csv"
}


def is_text_candidate(path: Path) -> bool:
    name = path.name.lower()
    if name.startswith(".env"):
        return True
    return path.suffix.lower() in TEXT_EXTENSIONS or not path.suffix


def scan_target(target: ScanTarget, *, include_pii: bool = True) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(target.content.splitlines(), start=1):
        findings.extend(scan_line(target, line_no, line, include_pii=include_pii))
    return findings


def scan_line(target: ScanTarget, line_no: int, line: str, *, include_pii: bool = True) -> list[Finding]:
    findings = _scan_line_for_secrets(target, line_no, line)
    if include_pii:
        findings.extend(_scan_line_for_pii(target, line_no, line))
    return findings


def _scan_line_for_secrets(target: ScanTarget, line_no: int, line: str) -> list[Finding]:
    findings: list[Finding] = []
    env_match = ENV_EXPORT_RE.match(line.strip())
    if env_match:
        key = env_match.group("key")
        raw_value = env_match.group("value").strip().strip('"\'')
        if raw_value and not looks_like_placeholder(raw_value):
            findings.append(
                Finding(
                    kind=FindingKind.SECRET,
                    detector="builtin-env-value",
                    rule_id="env-assignment",
                    path=target.display_path,
                    line=line_no,
                    column=line.index("=") + 2,
                    match=sanitize_inline_secret(line),
                    raw_value_present=False,
                    severity=Severity.HIGH,
                    confidence=0.93,
                    message=f"Potential sensitive environment variable {key}",
                    remediation=RemediationPlan(
                        summary="Replace committed environment values with placeholders and load real values from a local-only source.",
                        replacement_preview=f"{key}=<REDACTED>",
                        safe_autofix=True,
                    ),
                    metadata={"key": key, "masked_value": mask_value(raw_value)},
                )
            )
        return findings

    for match in SECRET_ASSIGNMENT_RE.finditer(line):
        key = match.group("key")
        value = match.group("value").strip().strip('"\'')
        if looks_like_placeholder(value):
            continue
        findings.append(
            Finding(
                kind=FindingKind.SECRET,
                detector="builtin-secret-assignment",
                rule_id="secret-assignment",
                path=target.display_path,
                line=line_no,
                column=match.start("value") + 1,
                match=sanitize_inline_secret(line[match.start(): match.end()]),
                raw_value_present=False,
                severity=Severity.HIGH,
                confidence=0.88,
                message=f"Potential secret-style assignment for {key}",
                remediation=RemediationPlan(
                    summary=f"Move {key} to a local secret store or environment injection and replace the committed value with a placeholder.",
                    replacement_preview=f"{key}=<REDACTED>",
                    safe_autofix=True,
                ),
                metadata={"key": key, "masked_value": mask_value(value)},
            )
        )
    return findings


def _scan_line_for_pii(target: ScanTarget, line_no: int, line: str) -> list[Finding]:
    findings: list[Finding] = []
    for match in EMAIL_RE.finditer(line):
        value = match.group(0)
        findings.append(
            Finding(
                kind=FindingKind.PII,
                detector="builtin-email-pattern",
                rule_id="email",
                path=target.display_path,
                line=line_no,
                column=match.start() + 1,
                match=mask_value(value, prefix=2, suffix=10),
                raw_value_present=False,
                severity=Severity.MEDIUM,
                confidence=0.8,
                message="Email-like PII detected",
                remediation=RemediationPlan(
                    summary="Replace personal email addresses with synthetic examples or test fixtures where possible.",
                    replacement_preview="user@example.com",
                    safe_autofix=False,
                ),
                metadata={"kind": "email"},
            )
        )
    for match in PHONE_RE.finditer(line):
        value = match.group(0)
        digits = re.sub(r"\D", "", value)
        if len(digits) < 7:
            continue
        findings.append(
            Finding(
                kind=FindingKind.PII,
                detector="builtin-phone-pattern",
                rule_id="phone",
                path=target.display_path,
                line=line_no,
                column=match.start() + 1,
                match=mask_value(digits, prefix=0, suffix=2),
                raw_value_present=False,
                severity=Severity.LOW,
                confidence=0.62,
                message="Phone-like PII detected",
                remediation=RemediationPlan(
                    summary="Replace real phone numbers with reserved or synthetic numbers in examples and fixtures.",
                    replacement_preview="5550100",
                    safe_autofix=False,
                ),
                metadata={"kind": "phone"},
            )
        )
    return findings
