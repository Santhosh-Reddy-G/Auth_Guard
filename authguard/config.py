"""Load targets.yaml and .env. Secrets are substituted in memory and never snapshotted."""

from __future__ import annotations

import os
import re
from pathlib import Path

import yaml
from dotenv import load_dotenv

from authguard.models import Persona, Target

_ENV_RE = re.compile(r"\$\{([A-Z0-9_]+)(?::-([^}]*))?\}")
_SECRET_KEYS = {"password", "token", "api_key", "secret", "authorization"}


class ConfigError(RuntimeError):
    pass


def project_root() -> Path:
    return Path(__file__).resolve().parent.parent


def load_env(root: Path | None = None) -> None:
    root = root or project_root()
    load_dotenv(root / ".env", override=False)


def _subst(value: str) -> str:
    def repl(match: re.Match[str]) -> str:
        name, default = match.group(1), match.group(2)
        if name in os.environ and os.environ[name] != "":
            return os.environ[name]
        if default is not None:
            return default
        raise ConfigError(
            f"Environment variable {name} is not set. Copy .env.example to .env and fill it in."
        )

    return _ENV_RE.sub(repl, value)


def _walk(node):
    if isinstance(node, str):
        return _subst(node)
    if isinstance(node, list):
        return [_walk(item) for item in node]
    if isinstance(node, dict):
        return {key: _walk(value) for key, value in node.items()}
    return node


def _strip_secrets(node):
    if isinstance(node, dict):
        clean = {}
        for key, value in node.items():
            if key.lower() in _SECRET_KEYS:
                clean[key] = "[redacted]"
            else:
                clean[key] = _strip_secrets(value)
        return clean
    if isinstance(node, list):
        return [_strip_secrets(item) for item in node]
    return node


def load_raw_config(path: Path | None = None) -> dict:
    load_env()
    path = path or project_root() / "targets.yaml"
    if not path.exists():
        raise ConfigError(f"Allowlist not found: {path}")
    with path.open("r", encoding="utf-8") as handle:
        raw = yaml.safe_load(handle) or {}
    return _walk(raw)


def load_targets(path: Path | None = None) -> tuple[dict, dict[str, Target]]:
    raw = load_raw_config(path)
    defaults = raw.get("defaults") or {}
    targets: dict[str, Target] = {}
    for entry in raw.get("targets") or []:
        merged = {**defaults, **entry}
        personas = []
        for persona in merged.get("personas") or []:
            personas.append(Persona.model_validate(persona))
        merged["personas"] = personas
        target = Target.model_validate(merged)
        targets[target.name] = target
    return defaults, targets


def public_snapshot(target: Target) -> dict:
    """Config stored on the run. Login secrets are removed."""
    data = target.model_dump(mode="json")
    return _strip_secrets(data)
