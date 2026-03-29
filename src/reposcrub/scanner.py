from __future__ import annotations

import re
from pathlib import Path

from reposcrub.config import ScanConfig
from reposcrub.detectors import is_text_candidate, scan_line, scan_target
from reposcrub.models import InputType, ScanReport, ScanStats, ScanTarget


class ScanError(RuntimeError):
    pass


class Scanner:
    def __init__(self, config: ScanConfig):
        self.config = config

    def run(self) -> ScanReport:
        input_type = self._resolve_input_type(self.config.target, self.config.input_type)
        stats = ScanStats(inputs_scanned=1)

        if input_type == InputType.DIFF:
            findings = self._scan_diff(self.config.target, stats)
        else:
            targets = list(self._collect_targets(self.config.target, input_type))
            findings = []
            for target in targets:
                stats.files_scanned += 1
                stats.bytes_scanned += len(target.content.encode("utf-8"))
                findings.extend(scan_target(target, include_pii=self.config.include_pii))

        stats.findings = len(findings)
        return ScanReport(
            root=str(self.config.target),
            input_type=input_type,
            findings=findings,
            stats=stats,
        )

    def _resolve_input_type(self, path: Path, requested: InputType) -> InputType:
        if requested != InputType.AUTO:
            return requested
        if path.is_dir():
            return InputType.DIRECTORY
        if path.is_file() and path.suffix.lower() in {".diff", ".patch"}:
            return InputType.DIFF
        if path.is_file():
            return InputType.FILE
        raise ScanError(f"Target does not exist: {path}")

    def _collect_targets(self, path: Path, input_type: InputType):
        if input_type == InputType.FILE:
            yield self._read_target(path)
            return
        if input_type == InputType.DIFF:
            return
        if input_type == InputType.DIRECTORY:
            for file_path in sorted(path.rglob("*")):
                if file_path.is_dir():
                    continue
                if not self.config.include_hidden and self._is_hidden(file_path, root=path):
                    continue
                if ".git" in file_path.parts:
                    continue
                if not is_text_candidate(file_path):
                    continue
                if file_path.stat().st_size > self.config.max_file_bytes:
                    continue
                yield self._read_target(file_path, root=path)
            return
        raise ScanError(f"Unsupported input type: {input_type}")

    def _scan_diff(self, path: Path, stats: ScanStats):
        try:
            content = path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise ScanError(f"Non-text diff is not supported in this slice: {path}") from exc

        stats.files_scanned = 1
        stats.bytes_scanned = len(content.encode("utf-8"))
        findings = []
        current_path = path.name
        current_line = 0
        hunk_re = re.compile(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")

        for raw_line in content.splitlines():
            if raw_line.startswith("+++ "):
                current_path = raw_line[4:].strip()
                if current_path.startswith("b/"):
                    current_path = current_path[2:]
                continue
            if raw_line.startswith("@@"):
                hunk_match = hunk_re.match(raw_line)
                if hunk_match:
                    current_line = int(hunk_match.group(1))
                continue
            if raw_line.startswith("+") and not raw_line.startswith("+++"):
                target = ScanTarget(path=path, display_path=current_path, content=raw_line[1:])
                findings.extend(scan_line(target, current_line or 1, raw_line[1:], include_pii=self.config.include_pii))
                current_line += 1
                continue
            if raw_line.startswith(" "):
                current_line += 1

        return findings

    def _read_target(self, path: Path, root: Path | None = None) -> ScanTarget:
        try:
            content = path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise ScanError(f"Non-text file is not supported in this slice: {path}") from exc
        display_path = str(path.relative_to(root)) if root and path != root else str(path)
        return ScanTarget(path=path, display_path=display_path, content=content)

    @staticmethod
    def _is_hidden(path: Path, *, root: Path) -> bool:
        try:
            rel_parts = path.relative_to(root).parts
        except ValueError:
            rel_parts = path.parts
        return any(part.startswith(".") for part in rel_parts)
