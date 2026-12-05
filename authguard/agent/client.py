"""LLM assist layer. Proposes and explains; never decides a verdict or sends a probe."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import httpx
from pydantic import BaseModel, Field

from authguard.models import Finding, Operation, RunRecord, Verdict


class IdClassificationProposal(BaseModel):
    id_params: list[str] = Field(default_factory=list)
    public_params: list[str] = Field(default_factory=list)
    identifying_fields: list[str] = Field(default_factory=list)
    rationale: str = ""


class FindingWriteupProposal(BaseModel):
    explanation: str
    remediation: str


class TriageSummaryProposal(BaseModel):
    summary: str


def _prompts_dir() -> Path:
    return Path(__file__).resolve().parent / "prompts"


def load_prompt(name: str) -> str:
    return (_prompts_dir() / name).read_text(encoding="utf-8")


class AgentClient:
    """Thin OpenAI-compatible chat-completions wrapper with caching, schema checks, and timeout."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        api_key: str | None = None,
        model: str | None = None,
        timeout_s: float = 12.0,
        cache_path: Path | None = None,
        enabled: bool = True,
    ) -> None:
        self.base_url = (base_url or os.environ.get("AUTHGUARD_LLM_BASE_URL") or "").rstrip("/")
        self.api_key = api_key or os.environ.get("AUTHGUARD_LLM_API_KEY") or ""
        self.model = model or os.environ.get("AUTHGUARD_LLM_MODEL") or "gpt-4o-mini"
        self.timeout_s = timeout_s
        self.enabled = enabled and bool(self.base_url and self.api_key)
        self.cache_path = cache_path or Path(".authguard_agent_cache.json")
        self._cache: dict[str, Any] = self._load_cache()

    @property
    def is_configured(self) -> bool:
        return self.enabled

    def _load_cache(self) -> dict[str, Any]:
        if self.cache_path.exists():
            try:
                data = json.loads(self.cache_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
            except Exception:
                return {}
        return {}

    def _save_cache(self) -> None:
        try:
            self.cache_path.write_text(
                json.dumps(self._cache, indent=2, ensure_ascii=True),
                encoding="utf-8",
            )
        except Exception:
            pass

    def _cache_key(self, kind: str, payload: dict[str, Any]) -> str:
        raw = json.dumps({"kind": kind, "model": self.model, "payload": payload}, sort_keys=True)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    async def _chat_json(self, kind: str, system_prompt: str, payload: dict[str, Any]) -> dict[str, Any] | None:
        if not self.enabled:
            return None
        key = self._cache_key(kind, payload)
        if key in self._cache and isinstance(self._cache[key], dict):
            return self._cache[key]

        url = f"{self.base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        body = {
            "model": self.model,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": json.dumps(payload, ensure_ascii=True)},
            ],
        }
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(self.timeout_s)) as client:
                response = await client.post(url, headers=headers, json=body)
            if response.status_code >= 400:
                return None
            data = response.json()
            content = data["choices"][0]["message"]["content"]
            parsed = json.loads(content)
            if isinstance(parsed, dict):
                self._cache[key] = parsed
                self._save_cache()
                return parsed
        except Exception:
            return None
        return None

    async def classify_operation(
        self,
        operation: Operation,
        sample_fields: list[str] | None = None,
    ) -> IdClassificationProposal | None:
        """Propose identifier params/fields. Output is filtered to real observed names."""
        valid_params = {p.name for p in operation.params}
        valid_fields = set(sample_fields or [])
        payload = {
            "method": operation.method,
            "path_template": operation.path_template,
            "summary": operation.summary,
            "params": [p.model_dump() for p in operation.params],
            "sample_fields": sorted(valid_fields),
        }
        raw = await self._chat_json("classify_ids_v1", load_prompt("classify_ids_v1.txt"), payload)
        if raw is None:
            return None
        try:
            proposal = IdClassificationProposal.model_validate(raw)
        except Exception:
            return None
        # Drop any hallucinated names not present in real captured data.
        return IdClassificationProposal(
            id_params=[p for p in proposal.id_params if p in valid_params],
            public_params=[p for p in proposal.public_params if p in valid_params],
            identifying_fields=[f for f in proposal.identifying_fields if f in valid_fields],
            rationale=proposal.rationale,
        )

    async def writeup_finding(self, finding: Finding) -> FindingWriteupProposal | None:
        """Generate a human-readable writeup and remediation for a confirmed finding."""
        if finding.verdict != Verdict.vulnerable:
            return None
        payload = {
            "method": finding.method,
            "path_template": finding.path_template,
            "as_persona": finding.as_persona,
            "owner_persona": finding.owner_persona,
            "object_id": finding.object_id,
            "severity": finding.severity.value if finding.severity else None,
            "response_status": finding.response_summary.status,
            "leaked_fields": finding.leaked_fields,
            "evidence": [e.model_dump() for e in finding.evidence],
        }
        raw = await self._chat_json("writeup_v1", load_prompt("writeup_v1.txt"), payload)
        if raw is None:
            return None
        try:
            proposal = FindingWriteupProposal.model_validate(raw)
            if not proposal.explanation.strip() or not proposal.remediation.strip():
                return None
            return proposal
        except Exception:
            return None

    async def triage_run(self, run: RunRecord) -> TriageSummaryProposal | None:
        """Generate an executive triage summary grounded in the run's scorecard and findings."""
        if run.scorecard is None:
            return None
        vulnerable = [
            {
                "method": f.method,
                "path_template": f.path_template,
                "severity": f.severity.value if f.severity else None,
                "as_persona": f.as_persona,
                "owner_persona": f.owner_persona,
                "leaked_keys": sorted(f.leaked_fields.keys()),
            }
            for f in run.findings
            if f.verdict == Verdict.vulnerable
        ]
        payload = {
            "target": run.target,
            "scorecard": run.scorecard.model_dump(mode="json"),
            "vulnerable_findings": vulnerable[:25],
        }
        raw = await self._chat_json("triage_v1", load_prompt("triage_v1.txt"), payload)
        if raw is None:
            return None
        try:
            proposal = TriageSummaryProposal.model_validate(raw)
            if not proposal.summary.strip():
                return None
            return proposal
        except Exception:
            return None
