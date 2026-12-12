"""Specialist sub-agents package for Custodian (Stage 2).

Includes runtime `SKILL.md` metadata loader so every sub-agent loads its
structured playbook and records the skill name/version in the audit trail.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Callable, Optional

from pydantic import BaseModel, ConfigDict

SKILLS_ROOT = Path(__file__).resolve().parent.parent.parent / "skills"


class SkillMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    version: str
    description: str
    skill_file: str


def load_skill_metadata(skill_dir_name: str) -> SkillMetadata:
    """Load and parse Name, Version, Description from `skills/<skill>/SKILL.md`."""
    path = SKILLS_ROOT / skill_dir_name / "SKILL.md"
    if not path.exists():
        raise FileNotFoundError(f"missing skill playbook: skills/{skill_dir_name}/SKILL.md")
    text = path.read_text(encoding="utf-8")

    def _extract(field: str, default: str) -> str:
        m = re.search(rf"\*\*{field}:\*\*\s*`?([^`\n]+)`?", text)
        return m.group(1).strip() if m else default

    return SkillMetadata(
        name=_extract("Name", skill_dir_name),
        version=_extract("Version", "1.0.0"),
        description=_extract("Description", ""),
        skill_file=f"skills/{skill_dir_name}/SKILL.md",
    )


AuditCallback = Callable[[str, str, str, dict[str, Any]], None]
