"""Typed contracts shared by every phase of a run."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Verdict(str, Enum):
    vulnerable = "vulnerable"
    denied = "denied"
    inconclusive = "inconclusive"
    error = "error"


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"


class LoginRecipe(BaseModel):
    type: Literal["bearer", "cookie", "api_key", "token"]
    method: str = "POST"
    path: str = ""
    json_body: dict[str, Any] | None = Field(default=None, alias="json")
    form: dict[str, Any] | None = None
    token_path: str = "token"
    header: str = "Authorization"
    prefix: str = "Bearer "
    cookie_name: str | None = None
    token: str | None = None
    api_key: str | None = None

    model_config = {"populate_by_name": True}


class Persona(BaseModel):
    id: str
    label: str
    role: Literal["user", "admin", "anonymous"] = "user"
    username: str | None = None
    login: LoginRecipe | None = None
    # Admin personas are not used as attackers: an admin reading a user
    # object is not, by itself, a broken object check.
    allow_cross_read: bool = False


class Target(BaseModel):
    name: str
    base_url: str
    owned: bool = False
    attested_at: datetime | None = None
    rate_limit_rps: float = 5
    request_budget: int = 400
    sample_size: int = 2
    request_timeout_s: float = 10
    allow_state_changing: bool = False
    spec_url: str | None = None
    har_path: str | None = None
    seed_collections: dict[str, str] = Field(default_factory=dict)
    seed_id_fields: dict[str, dict[str, str]] = Field(default_factory=dict)
    probe_path: str = "/api/me"
    identity_field: str = "username"
    personas: list[Persona] = Field(default_factory=list)


class Param(BaseModel):
    name: str
    location: Literal["path", "query", "header", "body"]
    is_identifier: bool = False
    schema_type: str | None = None


class Operation(BaseModel):
    id: str
    method: str
    path_template: str
    params: list[Param] = Field(default_factory=list)
    id_params: list[str] = Field(default_factory=list)
    summary: str = ""
    expects_object: bool = False
    source: Literal["openapi", "har", "crawl"] = "openapi"

    @property
    def resource_key(self) -> str:
        parts: list[str] = []
        for part in self.path_template.split("/"):
            if part.startswith("{") and part.endswith("}"):
                continue
            parts.append(part)
        return "/".join(parts).rstrip("/") or "/"


class OwnedObject(BaseModel):
    persona_id: str
    operation_id: str
    resource_key: str
    object_id: str
    param_values: dict[str, str]
    identifying_fields: dict[str, str] = Field(default_factory=dict)
    baseline_status: int | None = None
    baseline_body: Any = None
    created_by_tool: bool = False


class TestCase(BaseModel):
    id: str
    operation_id: str
    method: str
    path_template: str
    url_path: str
    query: dict[str, str] = Field(default_factory=dict)
    json_body: Any = None
    as_persona: str
    owner_persona: str
    object_id: str
    identifying_fields: dict[str, str] = Field(default_factory=dict)
    expects: Literal["deny"] = "deny"
    created_by_tool: bool = False


class ResponseSummary(BaseModel):
    status: int
    duration_ms: float
    shape: str
    body: Any = None
    body_text: str = ""
    content_type: str = ""
    headers: dict[str, str] = Field(default_factory=dict)


class Evidence(BaseModel):
    signal: str
    detail: str


class Finding(BaseModel):
    id: str
    test_case_id: str
    method: str
    path_template: str
    url_path: str
    as_persona: str
    owner_persona: str
    object_id: str
    verdict: Verdict
    severity: Severity | None = None
    title: str
    request_line: str
    response_summary: ResponseSummary
    owner_summary: ResponseSummary | None = None
    leaked_fields: dict[str, str] = Field(default_factory=dict)
    evidence: list[Evidence] = Field(default_factory=list)
    repro_curl: str = ""
    writeup: str = ""
    remediation: str = ""
    writeup_source: Literal["agent", "engine"] = "engine"


class Attestation(BaseModel):
    statement: str
    attested_at: datetime
    source: Literal["cli", "dashboard"]
    target: str


ATTESTATION_STATEMENT = (
    "I own this application or I have written permission to test it. "
    "AuthGuard may send authorization probes only to this allowlisted host."
)


class Scorecard(BaseModel):
    target: str
    operations_discovered: int = 0
    operations_tested: int = 0
    operations_skipped_public: int = 0
    requests_sent: int = 0
    duration_s: float = 0
    findings_by_severity: dict[str, int] = Field(default_factory=dict)
    verdicts: dict[str, int] = Field(default_factory=dict)
    vulnerable: int = 0
    denied: int = 0
    inconclusive: int = 0
    errors: int = 0
    known_bugs: int | None = None
    known_found: int | None = None
    false_positives: int | None = None
    recall: float | None = None
    precision: float | None = None
    budget_exhausted: bool = False


class RunRecord(BaseModel):
    id: str
    target: str
    base_url: str
    status: Literal["queued", "running", "finished", "failed"]
    started_at: datetime
    finished_at: datetime | None = None
    attestation: Attestation | None = None
    config_snapshot: dict[str, Any] = Field(default_factory=dict)
    scorecard: Scorecard | None = None
    summary: str = ""
    summary_source: Literal["agent", "engine", ""] = ""
    error: str | None = None
    plan: list[dict[str, Any]] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
