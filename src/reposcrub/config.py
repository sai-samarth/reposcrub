from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, Field

from reposcrub.models import InputType, OutputFormat


class ScanConfig(BaseModel):
    target: Path
    input_type: InputType = InputType.AUTO
    output_format: OutputFormat = OutputFormat.TEXT
    include_hidden: bool = True
    max_file_bytes: int = Field(default=200_000, ge=1)
    include_pii: bool = True
    mask_output: bool = True
