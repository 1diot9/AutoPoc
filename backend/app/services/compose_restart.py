"""Compose ``restart`` policy helpers: detect and rewrite forbidden auto-restart."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

# Compose auto-restart that survives docker stop + daemon restart / host wake.
_FORBIDDEN_RESTART = re.compile(
    r"(?P<prefix>^[ \t]*restart[ \t]*:[ \t]*)"
    r"(?P<q>[\"']?)"
    r"(?P<val>always|yes|true|unless-stopped|on-failure(?::[ \t]*\d+)?)"
    r"(?P=q)"
    r"(?P<suffix>[ \t]*(?:#.*)?)?$",
    re.IGNORECASE | re.MULTILINE,
)

_COMPOSE_NAMES = {
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
}


@dataclass(frozen=True)
class RestartViolation:
    path: Path
    line_no: int
    line: str
    value: str


def _scan_roots(work_dir: Path) -> list[Path]:
    """Include sibling ``docker/`` when cwd is ``poc/`` (PoC often edits the lab compose)."""
    root = Path(work_dir)
    roots: list[Path] = []
    if root.is_dir():
        roots.append(root)
    if root.name == "poc":
        sibling = root.parent / "docker"
        if sibling.is_dir():
            roots.append(sibling)
    elif root.name != "docker":
        nested = root / "docker"
        if nested.is_dir():
            roots.append(nested)
    # de-dupe
    out: list[Path] = []
    seen: set[Path] = set()
    for r in roots:
        try:
            key = r.resolve()
        except OSError:
            key = r
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out


def iter_compose_files(work_dir: Path) -> list[Path]:
    """Find compose YAML under a docker/poc work directory (and sibling docker/)."""
    found: list[Path] = []
    seen: set[Path] = set()

    def _add(p: Path) -> None:
        try:
            key = p.resolve()
        except OSError:
            key = p
        if key in seen or not p.is_file():
            return
        seen.add(key)
        found.append(p)

    for root in _scan_roots(work_dir):
        for name in _COMPOSE_NAMES:
            _add(root / name)
        try:
            for p in root.rglob("*"):
                if not p.is_file():
                    continue
                if p.name.lower() in _COMPOSE_NAMES or (
                    p.suffix.lower() in (".yml", ".yaml")
                    and "compose" in p.name.lower()
                ):
                    _add(p)
        except OSError:
            pass
    return found


def find_restart_violations(work_dir: Path) -> list[RestartViolation]:
    """Return every forbidden ``restart:`` occurrence under ``work_dir``."""
    out: list[RestartViolation] = []
    for path in iter_compose_files(work_dir):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for i, line in enumerate(text.splitlines(), start=1):
            m = _FORBIDDEN_RESTART.match(line)
            if m:
                out.append(
                    RestartViolation(
                        path=path,
                        line_no=i,
                        line=line.rstrip(),
                        value=m.group("val"),
                    )
                )
    return out


def rewrite_restart_to_no(text: str) -> tuple[str, int]:
    """Rewrite forbidden restart lines to ``restart: \"no\"``. Returns (text, n)."""

    def _sub(m: re.Match[str]) -> str:
        return f'{m.group("prefix")}"no"{m.group("suffix") or ""}'

    new_text, n = _FORBIDDEN_RESTART.subn(_sub, text)
    return new_text, n


def fix_compose_restart_policies(work_dir: Path) -> list[Path]:
    """Rewrite forbidden restart policies to ``restart: \"no\"``. Returns fixed paths."""
    fixed: list[Path] = []
    for path in iter_compose_files(work_dir):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        new_text, n = rewrite_restart_to_no(text)
        if n <= 0 or new_text == text:
            continue
        try:
            path.write_text(new_text, encoding="utf-8")
        except OSError:
            continue
        fixed.append(path)
    return fixed


def format_observer_correction(
    *,
    work_dir: Path,
    violations: list[RestartViolation],
    fixed: list[Path],
) -> str:
    """Build the resume prompt injected after Observer interrupt."""
    lines = [
        "## Observer correction — compose restart policy",
        "",
        "Forbidden compose `restart:` policies were detected "
        "(always / yes / true / unless-stopped / on-failure).",
        "AutoPoc requires `restart: \"no\"` or omitting `restart` entirely, "
        "so `docker stop` after the phase stays stopped across Docker daemon restarts.",
        "",
    ]
    if violations:
        lines.append("Detected:")
        for v in violations[:20]:
            try:
                rel = v.path.relative_to(work_dir)
            except ValueError:
                rel = v.path
            lines.append(f"- `{rel}`:{v.line_no} → `{v.line.strip()}`")
        lines.append("")
    if fixed:
        lines.append("Already rewritten on disk to `restart: \"no\"`:")
        for p in fixed:
            try:
                rel = p.relative_to(work_dir)
            except ValueError:
                rel = p
            lines.append(f"- `{rel}`")
        lines.append("")
    lines.extend(
        [
            "Required next steps:",
            "1. Keep all compose `restart` as `\"no\"` (or omit). Do **not** restore always/yes.",
            "2. If containers were already created with a restart policy, recreate them "
            "(`docker compose up -d --force-recreate` or equivalent) so running containers "
            "no longer auto-restart.",
            "3. Continue the lab goals and finalize `env.json`.",
        ]
    )
    return "\n".join(lines)
