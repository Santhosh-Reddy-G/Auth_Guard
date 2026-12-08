"""Four phases, one run. Map, seed, cross-test, judge."""

from __future__ import annotations

import time
import uuid
from typing import Any

import httpx

from authguard.agent.client import AgentClient
from authguard.auth.session import USER_AGENT, PersonaSession
from authguard.engine.fields import (
    extract_records,
    identifying_fields,
    is_soft_error,
    parse_body,
    shape_of,
)
from authguard.engine.oracle import judge
from authguard.engine.planner import ANON, build_cases, materialise, scope_rows
from authguard.engine.runner import perform
from authguard.live import EventBus
from authguard.mapper.crawl import crawl
from authguard.mapper.har import load_har
from authguard.mapper.openapi import load_openapi, operations_from_spec
from authguard.models import (
    ATTESTATION_STATEMENT,
    Attestation,
    Evidence,
    Finding,
    Operation,
    OwnedObject,
    Persona,
    ResponseSummary,
    RunRecord,
    Scorecard,
    Target,
    TestCase,
    Verdict,
    utcnow,
)
from authguard.observe import span
from authguard.safety import SAFE_METHODS, BudgetExceeded, Gate, PolicyError, assert_allowlisted

_MISSING = "authguard-missing-00000000"


class ScanAborted(RuntimeError):
    pass


def bind_record(
    operation: Operation,
    record: dict[str, Any],
    id_fields: dict[str, str] | None = None,
) -> dict[str, Any] | None:
    if not isinstance(record, dict):
        return None
    values: dict[str, str] = {}
    for name in operation.id_params:
        found = _lookup(record, (id_fields or {}).get(name, name))
        if found is None:
            return None
        values[name] = str(found)
    if not values:
        return None
    return {"object_id": values[operation.id_params[0]], "param_values": values}


def _lookup(record: dict[str, Any], name: str) -> Any:
    if name in record and record[name] not in (None, ""):
        return record[name]
    lowered = {str(key).lower(): value for key, value in record.items()}
    if name.lower() in lowered and lowered[name.lower()] not in (None, ""):
        return lowered[name.lower()]
    if name.endswith("_id") and record.get("id") not in (None, ""):
        return record.get("id")
    return None


def _collection_for(
    item: Operation,
    collections: list[Operation],
    target: Target,
) -> Operation | None:
    configured_path = target.seed_collections.get(item.path_template)
    if configured_path:
        for operation in collections:
            if operation.path_template == configured_path:
                return operation
        raise ScanAborted(
            f"Seed collection '{configured_path}' configured for "
            f"'{item.path_template}' was not discovered."
        )
    prefix = item.path_template.split("{")[0].rstrip("/")
    for operation in collections:
        if operation.path_template.rstrip("/") == prefix:
            return operation
    return None


def _json(response: httpx.Response) -> Any:
    parsed = parse_body(response.text or "")
    return parsed


def engine_writeup(finding: Finding) -> tuple[str, str]:
    leaked = ", ".join(f"{key} = {value}" for key, value in finding.leaked_fields.items()) or "the owner's fields"
    actor = "An anonymous caller" if finding.as_persona == "anon" else f"Persona {finding.as_persona}"
    explanation = (
        f"{actor} sent {finding.method} {finding.path_template} aimed at an object owned by "
        f"{finding.owner_persona} ({finding.object_id}). The server answered HTTP {finding.response_summary.status} "
        f"and the body contained the owner's own data: {leaked}. "
        "During setup the same operation, given a nonexistent id and given no session, produced a deny fingerprint. "
        "This response matched neither that fingerprint nor the attacker's own record. "
        "The server treated the identifier as authority to read the object."
    )
    remediation = (
        "Check ownership in the handler that loads the object. Compare the record's owner to the authenticated "
        "principal, and on failure return the same status and body shape you already use for a missing id — "
        "without the record. Cover it with a test that logs in as a second user and requests the first user's id."
    )
    return explanation, remediation


def _curl(target: Target, case: TestCase) -> str:
    url = target.base_url.rstrip("/") + "/" + case.url_path.lstrip("/")
    if case.query:
        pairs = "&".join(f"{key}={value}" for key, value in case.query.items())
        url = f"{url}?{pairs}"
    parts = [f"curl -sS -X {case.method} '{url}'"]
    if case.as_persona != "anon":
        var = f"{case.as_persona.upper()}_TOKEN"
        parts.append(f'-H "Authorization: Bearer ${var}"')
    if case.json_body is not None:
        parts.append("-H 'Content-Type: application/json' --data '{\"note\":\"authguard-ownership-probe\"}'")
    return " ".join(parts)


async def map_target(
    target: Target,
    gate: Gate,
    *,
    spec_override: str | None = None,
    har_override: str | None = None,
) -> list[Operation]:
    spec_url = spec_override or target.spec_url
    har_path = har_override or target.har_path
    if spec_url:
        if spec_url.startswith("http://") or spec_url.startswith("https://"):
            assert_allowlisted(target, spec_url)
            async with httpx.AsyncClient(
                timeout=target.request_timeout_s,
                follow_redirects=False,
                headers={"User-Agent": USER_AGENT, "X-AuthGuard": "authorized-scan"},
            ) as client:
                response = await gate.send(client, "GET", spec_url)
            spec = response.json()
            return operations_from_spec(spec)
        spec = load_openapi(spec_url)
        return operations_from_spec(spec)
    if har_path:
        return load_har(har_path)
    async with httpx.AsyncClient(
        timeout=target.request_timeout_s,
        follow_redirects=False,
        headers={"User-Agent": USER_AGENT},
    ) as client:
        return await crawl(gate, client, target.base_url)


async def preview_plan(
    target: Target,
    *,
    state_changing: bool,
    spec_override: str | None = None,
    har_override: str | None = None,
) -> dict[str, Any]:
    if state_changing and not target.allow_state_changing:
        raise PolicyError(
            f"Target '{target.name}' does not allow state-changing probes."
        )
    gate = Gate(target, state_changing=False)
    with span("map", target=target.name):
        operations = await map_target(target, gate, spec_override=spec_override, har_override=har_override)
    rows = scope_rows(operations, target.base_url, state_changing=state_changing)
    return {
        "target": target.name,
        "base_url": target.base_url,
        "state_changing": state_changing,
        "rate_limit_rps": target.rate_limit_rps,
        "request_budget": target.request_budget,
        "requests_sent_for_plan": gate.sent,
        "operations": rows,
        "statement": (
            "Safe methods only (GET, HEAD, OPTIONS). Login may POST credentials to the allowlisted login path. "
            "DELETE is never sent."
            if not state_changing
            else "State-changing probes are opted in. Only objects created during setup will be mutated. DELETE is never sent."
        ),
    }


async def run_scan(
    target: Target,
    *,
    attestation: Attestation,
    state_changing: bool = False,
    confirm_scope: bool = False,
    spec_override: str | None = None,
    har_override: str | None = None,
    bus: EventBus | None = None,
    run_id: str | None = None,
    use_agent: bool = True,
) -> RunRecord:
    if attestation.statement != ATTESTATION_STATEMENT or attestation.target != target.name:
        raise PolicyError("A scan requires the exact ownership attestation for this target.")
    if not target.owned:
        raise PolicyError(f"Target '{target.name}' is not marked owned.")
    if state_changing and not target.allow_state_changing:
        raise PolicyError(f"Target '{target.name}' does not allow state-changing probes.")
    if state_changing and not confirm_scope:
        raise PolicyError(
            "State-changing mode requires the scope to be confirmed before any probe is sent."
        )

    bus = bus or EventBus()
    started = time.perf_counter()
    run = RunRecord(
        id=run_id or uuid.uuid4().hex[:12],
        target=target.name,
        base_url=target.base_url,
        status="running",
        started_at=utcnow(),
        attestation=attestation,
    )
    gate = Gate(target, state_changing=state_changing)
    agent = AgentClient(enabled=use_agent)
    sessions: dict[str, PersonaSession] = {}
    budget_exhausted = False
    try:
        bus.emit("phase", phase="map", message=f"Reading endpoints on {target.base_url}")
        with span("map", target=target.name, run=run.id):
            operations = await map_target(
                target, gate, spec_override=spec_override, har_override=har_override
            )
        if agent.is_configured:
            for op in operations:
                if not op.id_params and op.params:
                    proposal = await agent.classify_operation(op)
                    if proposal and proposal.id_params:
                        op.id_params = list(dict.fromkeys(op.id_params + proposal.id_params))
                        for param in op.params:
                            if param.name in proposal.id_params:
                                param.is_identifier = True
                        op.expects_object = True
        plan = scope_rows(operations, target.base_url, state_changing=state_changing)
        run.plan = plan
        bus.emit("plan", operations=plan, host=target.base_url, state_changing=state_changing)
        if not operations:
            raise ScanAborted("The mapper found no operations. Check the spec URL, HAR, or crawl.")

        bus.emit("phase", phase="seed", message="Logging in and collecting each persona's own objects")
        with span("seed", target=target.name, run=run.id):
            sessions, owned, skipped = await _seed(target, gate, operations, state_changing=state_changing)
        bus.emit(
            "seeded",
            objects=len(owned),
            skipped_public=[op.path_template for op in skipped],
        )
        if not owned:
            raise ScanAborted(
                "Seed captured no owner-specific objects. Check the login recipes, probe path, "
                "and that each persona has an object in a configured collection."
            )

        bus.emit("phase", phase="cross-test", message="Replaying each object with the other personas' sessions")
        for session in sessions.values():
            if session.persona.role != "anonymous":
                await session.assert_identity()

        personas = [p for p in target.personas if p.role != "admin"]
        cases = build_cases(operations, owned, personas, state_changing=state_changing)
        fingerprints = await _fingerprints(target, sessions, cases)
        bus.emit("progress", done=0, total=len(cases))

        findings: list[Finding] = []
        with span("cross-test", target=target.name, cases=len(cases)):
            for index, case in enumerate(cases, start=1):
                try:
                    finding = await _judge_case(target, sessions, owned, case, fingerprints)
                except BudgetExceeded:
                    budget_exhausted = True
                    bus.emit("budget", message="Request budget exhausted. Stopping.")
                    break
                except PolicyError:
                    raise
                except Exception as exc:
                    finding = _error_finding(case, str(exc))
                findings.append(finding)
                if finding.verdict == Verdict.vulnerable:
                    bus.emit(
                        "finding",
                        finding=finding.model_dump(mode="json"),
                    )
                bus.emit("progress", done=index, total=len(cases))

        if agent.is_configured:
            for finding in findings:
                if finding.verdict == Verdict.vulnerable:
                    writeup_proposal = await agent.writeup_finding(finding)
                    if writeup_proposal is not None:
                        finding.writeup = writeup_proposal.explanation
                        finding.remediation = writeup_proposal.remediation
                        finding.writeup_source = "agent"

        run.findings = findings
        run.status = "finished"
        run.finished_at = utcnow()
        run.scorecard = _scorecard(
            target,
            operations,
            cases,
            skipped,
            findings,
            requests_sent=gate.sent,
            duration_s=time.perf_counter() - started,
            budget_exhausted=budget_exhausted,
        )
        run.summary = _engine_summary(run)
        run.summary_source = "engine"
        if agent.is_configured:
            triage = await agent.triage_run(run)
            if triage is not None:
                run.summary = triage.summary
                run.summary_source = "agent"
        bus.emit("finished", scorecard=run.scorecard.model_dump(mode="json"), summary=run.summary)
        return run
    except (PolicyError, ScanAborted, AuthError) as exc:
        run.status = "failed"
        run.error = str(exc)
        run.finished_at = utcnow()
        bus.emit("failed", message=str(exc))
        return run
    finally:
        for session in sessions.values():
            await session.aclose()


# Imported lazily-friendly alias used in the except clause above.
from authguard.auth.session import AuthError  # noqa: E402


async def _seed(
    target: Target,
    gate: Gate,
    operations: list[Operation],
    *,
    state_changing: bool,
) -> tuple[dict[str, PersonaSession], list[OwnedObject], list[Operation]]:
    sessions: dict[str, PersonaSession] = {}
    live_personas = [persona for persona in target.personas if persona.role != "admin"]
    for persona in live_personas:
        session = PersonaSession(target, persona, gate)
        sessions[persona.id] = session
        await session.login()
        await session.assert_identity()
    anon = PersonaSession(target, ANON, gate)
    sessions[ANON.id] = anon

    collections = [op for op in operations if op.method == "GET" and not op.id_params]
    items = [op for op in operations if op.method == "GET" and op.id_params]
    lists: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for operation in collections:
        for persona in live_personas:
            url = _url(target, operation.path_template)
            response = await sessions[persona.id].request("GET", url)
            payload = _json(response) if response.status_code < 400 else None
            lists[(operation.path_template, persona.id)] = extract_records(payload)

    me: dict[str, Any] = {}
    for persona in live_personas:
        response = await sessions[persona.id].probe()
        payload = _json(response) or {}
        if isinstance(payload, dict):
            for nested_key in ("data", "user"):
                if isinstance(payload.get(nested_key), dict):
                    merged = dict(payload)
                    merged.update(payload[nested_key])
                    payload = merged
                    break
        me[persona.id] = payload

    owned: list[OwnedObject] = []
    skipped: list[Operation] = []
    for item in items:
        collection = _collection_for(item, collections, target)
        per_persona: dict[str, list[dict[str, Any]]] = {}
        for persona in live_personas:
            found: list[dict[str, Any]] = []
            records = lists.get((collection.path_template, persona.id), []) if collection else []
            for record in records:
                bound = bind_record(item, record, target.seed_id_fields.get(item.path_template))
                if bound:
                    found.append(bound)
            if not found:
                bound = bind_record(
                    item,
                    me.get(persona.id) or {},
                    target.seed_id_fields.get(item.path_template),
                )
                if bound:
                    found.append(bound)
            deduped: dict[str, dict[str, Any]] = {}
            for bound in found:
                deduped[bound["object_id"]] = bound
            per_persona[persona.id] = list(deduped.values())[: target.sample_size]

        id_sets = [frozenset(item_["object_id"] for item_ in bounds) for bounds in per_persona.values()]
        nonempty = [ids for ids in id_sets if ids]
        if len(nonempty) >= 2 and len(set(nonempty)) == 1:
            me_bounds = {
                persona.id: bind_record(
                    item,
                    me.get(persona.id) or {},
                    target.seed_id_fields.get(item.path_template),
                )
                for persona in live_personas
            }
            me_ids = {b["object_id"] for b in me_bounds.values() if b}
            if len(me_ids) >= 2:
                per_persona = {pid: [b] if b else [] for pid, b in me_bounds.items()}
            else:
                skipped.append(item)
                continue
        if not any(per_persona.values()):
            continue

        baselines: dict[tuple[str, str], tuple[dict[str, Any], httpx.Response]] = {}
        for persona in live_personas:
            for bound in per_persona[persona.id]:
                path, query = materialise(item, bound["param_values"])
                if path is None:
                    continue
                response = await sessions[persona.id].request(
                    "GET", _url(target, path), params=query or None
                )
                baselines[(persona.id, bound["object_id"])] = (bound, response)

        persona_ids = [persona.id for persona in live_personas]
        for persona in live_personas:
            others = [pid for pid in persona_ids if pid != persona.id]
            other_body = None
            if others and per_persona.get(others[0]):
                other_key = (others[0], per_persona[others[0]][0]["object_id"])
                if other_key in baselines:
                    other_body = _json(baselines[other_key][1])
            for bound in per_persona[persona.id]:
                key = (persona.id, bound["object_id"])
                if key not in baselines:
                    continue
                owner_body = _json(baselines[key][1])
                fields = identifying_fields(owner_body, other_body)
                if not fields:
                    continue
                response = baselines[key][1]
                owned.append(
                    OwnedObject(
                        persona_id=persona.id,
                        operation_id=item.id,
                        resource_key=item.resource_key,
                        object_id=bound["object_id"],
                        param_values=bound["param_values"],
                        identifying_fields=fields,
                        baseline_status=response.status_code,
                        baseline_body=owner_body,
                        created_by_tool=False,
                    )
                )

    if state_changing:
        created = await _create_setup_objects(target, sessions, operations, owned, live_personas)
        owned.extend(created)
    return sessions, owned, skipped


async def _create_setup_objects(
    target: Target,
    sessions: dict[str, PersonaSession],
    operations: list[Operation],
    owned: list[OwnedObject],
    personas: list[Persona],
) -> list[OwnedObject]:
    resources = {obj.resource_key for obj in owned}
    created: list[OwnedObject] = []
    creator = personas[0]
    for operation in operations:
        if operation.method != "POST" or operation.id_params:
            continue
        if operation.resource_key not in resources:
            continue
        response = await sessions[creator.id].request(
            "POST",
            _url(target, operation.path_template),
            json={"note": "authguard-setup", "item": "probe"},
        )
        if response.status_code >= 400:
            continue
        record = _json(response)
        if not isinstance(record, dict):
            continue
        siblings = [
            op
            for op in operations
            if op.method == "GET" and op.resource_key == operation.resource_key and op.id_params
        ]
        if not siblings:
            continue
        bound = bind_record(
            siblings[0],
            record,
            target.seed_id_fields.get(siblings[0].path_template),
        )
        if not bound:
            continue
        other = next((obj for obj in owned if obj.persona_id != creator.id), None)
        fields = identifying_fields(record, other.baseline_body if other else None)
        if not fields:
            continue
        created.append(
            OwnedObject(
                persona_id=creator.id,
                operation_id=siblings[0].id,
                resource_key=operation.resource_key,
                object_id=bound["object_id"],
                param_values=bound["param_values"],
                identifying_fields=fields,
                baseline_status=response.status_code,
                baseline_body=record,
                created_by_tool=True,
            )
        )
    return created


async def _fingerprints(
    target: Target,
    sessions: dict[str, PersonaSession],
    cases: list[TestCase],
) -> dict[str, dict[str, set]]:
    seen: set[str] = set()
    fingerprints: dict[str, dict[str, set]] = {}
    alice = next(iter(p for p in sessions if p != "anon"), None)
    if alice is None:
        return fingerprints
    for case in cases:
        if case.operation_id in seen:
            continue
        seen.add(case.operation_id)
        # Reconstruct param values from the template difference is unnecessary:
        # send the missing id under every placeholder we can see on this one case's operation.
        # The case url is already bound; the fingerprint uses a synthetic id on the template.
        operation_path = case.path_template
        names = _placeholders(operation_path)
        path = operation_path
        query = {key: _MISSING for key in case.query}
        for name in names:
            path = path.replace("{" + name + "}", _MISSING)
        if "{" in path:
            continue
        auth_resp = await sessions[alice].request(
            case.method if case.method in SAFE_METHODS else "GET",
            _url(target, path),
            params=query or None,
        )
        anon_resp = await sessions["anon"].request(
            "GET",
            _url(target, path),
            params=query or None,
        )
        statuses = {auth_resp.status_code, anon_resp.status_code}
        shapes = set()
        for response in (auth_resp, anon_resp):
            body = _json(response)
            if response.status_code >= 400 or is_soft_error(response.status_code, body, response.text or ""):
                shapes.add(shape_of(response.status_code, body if body is not None else response.text))
        fingerprints[case.operation_id] = {"statuses": statuses, "shapes": shapes}
    return fingerprints


def _placeholders(template: str) -> list[str]:
    import re

    return re.findall(r"\{([^}]+)\}", template)


async def _judge_case(
    target: Target,
    sessions: dict[str, PersonaSession],
    owned: list[OwnedObject],
    case: TestCase,
    fingerprints: dict[str, dict[str, set]],
) -> Finding:
    session = sessions[case.as_persona]
    response, summary = await perform(session, target.base_url, case)
    raw = _json(response)
    attacker_values: set[str] = set()
    for obj in owned:
        if obj.persona_id == case.as_persona and obj.resource_key and obj.operation_id == case.operation_id:
            attacker_values.update(obj.identifying_fields.values())
    fp = fingerprints.get(case.operation_id, {"statuses": set(), "shapes": set()})
    verdict, severity, leaked, evidence = judge(
        status=response.status_code,
        body=raw,
        body_text=response.text or "",
        shape=summary.shape,
        owner_fields=case.identifying_fields,
        attacker_values=attacker_values,
        deny_statuses=set(fp.get("statuses") or []),
        deny_shapes=set(fp.get("shapes") or []),
        method=case.method,
        path_template=case.path_template,
        attacker_is_anonymous=case.as_persona == "anon",
    )
    if verdict == Verdict.vulnerable:
        try:
            again, _again_summary = await perform(session, target.base_url, case)
        except BudgetExceeded:
            raise
        again_body = _json(again)
        again_verdict, _, again_leaked, _ = judge(
            status=again.status_code,
            body=again_body,
            body_text=again.text or "",
            shape=shape_of(again.status_code, again_body if again_body is not None else again.text),
            owner_fields=case.identifying_fields,
            attacker_values=attacker_values,
            deny_statuses=set(fp.get("statuses") or []),
            deny_shapes=set(fp.get("shapes") or []),
            method=case.method,
            path_template=case.path_template,
            attacker_is_anonymous=case.as_persona == "anon",
        )
        if again_verdict == Verdict.vulnerable:
            leaked = again_leaked or leaked
            evidence.append(Evidence(signal="retest", detail="A second request reproduced the same leak."))
        else:
            verdict = Verdict.inconclusive
            severity = None
            leaked = {}
            evidence.append(
                Evidence(
                    signal="retest",
                    detail="The second request did not reproduce it. Marked inconclusive rather than reported.",
                )
            )
    owner = next(
        (
            obj
            for obj in owned
            if obj.persona_id == case.owner_persona and obj.object_id == case.object_id and obj.operation_id == case.operation_id
        ),
        None,
    )
    keep = set(leaked.values())
    _, stored = await _resummarise(response, summary, keep)
    owner_summary = None
    if owner and owner.baseline_body is not None:
        owner_summary = ResponseSummary(
            status=owner.baseline_status or 0,
            duration_ms=0,
            shape=shape_of(owner.baseline_status or 0, owner.baseline_body),
            body=_keep_scrub(owner.baseline_body, keep or set(case.identifying_fields.values())),
            body_text="",
            content_type="application/json",
        )
    finding = Finding(
        id=uuid.uuid4().hex[:12],
        test_case_id=case.id,
        method=case.method,
        path_template=case.path_template,
        url_path=case.url_path,
        as_persona=case.as_persona,
        owner_persona=case.owner_persona,
        object_id=case.object_id,
        verdict=verdict,
        severity=severity,
        title=_title(case, verdict),
        request_line=f"{case.method} {case.url_path}",
        response_summary=stored,
        owner_summary=owner_summary,
        leaked_fields=leaked,
        evidence=evidence,
        repro_curl=_curl(target, case),
    )
    if verdict == Verdict.vulnerable:
        finding.writeup, finding.remediation = engine_writeup(finding)
    return finding


async def _resummarise(
    response: httpx.Response, summary: ResponseSummary, keep: set[str]
) -> tuple[httpx.Response, ResponseSummary]:
    from authguard.redact import scrub

    body = summary.body
    if keep:
        raw = _json(response)
        body = scrub(raw if raw is not None else summary.body, keep)
    summary = summary.model_copy(update={"body": body})
    return response, summary


def _keep_scrub(body: Any, keep: set[str]) -> Any:
    from authguard.redact import scrub

    return scrub(body, keep)


def _title(case: TestCase, verdict: Verdict) -> str:
    if verdict == Verdict.vulnerable:
        actor = "an anonymous caller" if case.as_persona == "anon" else case.as_persona
        return f"{case.method} {case.path_template} returns {case.owner_persona}'s object to {actor}"
    if verdict == Verdict.denied:
        return f"{case.method} {case.path_template} denied {case.as_persona}"
    if verdict == Verdict.error:
        return f"{case.method} {case.path_template} errored"
    return f"{case.method} {case.path_template} inconclusive for {case.as_persona}"


def _error_finding(case: TestCase, message: str) -> Finding:
    return Finding(
        id=uuid.uuid4().hex[:12],
        test_case_id=case.id,
        method=case.method,
        path_template=case.path_template,
        url_path=case.url_path,
        as_persona=case.as_persona,
        owner_persona=case.owner_persona,
        object_id=case.object_id,
        verdict=Verdict.error,
        title=_title(case, Verdict.error),
        request_line=f"{case.method} {case.url_path}",
        response_summary=ResponseSummary(status=0, duration_ms=0, shape="error", body={"error": message[:300]}),
        evidence=[Evidence(signal="transport", detail=message[:300])],
    )


def _scorecard(
    target: Target,
    operations: list[Operation],
    cases: list[TestCase],
    skipped: list[Operation],
    findings: list[Finding],
    *,
    requests_sent: int,
    duration_s: float,
    budget_exhausted: bool,
) -> Scorecard:
    verdicts: dict[str, int] = {}
    severities: dict[str, int] = {}
    for finding in findings:
        verdicts[finding.verdict.value] = verdicts.get(finding.verdict.value, 0) + 1
        if finding.verdict == Verdict.vulnerable and finding.severity:
            severities[finding.severity.value] = severities.get(finding.severity.value, 0) + 1
    tested = len({case.operation_id for case in cases})
    return Scorecard(
        target=target.name,
        operations_discovered=len(operations),
        operations_tested=tested,
        operations_skipped_public=len(skipped),
        requests_sent=requests_sent,
        duration_s=round(duration_s, 2),
        findings_by_severity=severities,
        verdicts=verdicts,
        vulnerable=verdicts.get("vulnerable", 0),
        denied=verdicts.get("denied", 0),
        inconclusive=verdicts.get("inconclusive", 0),
        errors=verdicts.get("error", 0),
        budget_exhausted=budget_exhausted,
    )


def _engine_summary(run: RunRecord) -> str:
    card = run.scorecard
    if card is None:
        return ""
    counts = card.findings_by_severity
    parts = [f"{counts[name]} {name}" for name in ("critical", "high", "medium", "low") if counts.get(name)]
    mix = ", ".join(parts) if parts else "no confirmed findings"
    return (
        f"{card.vulnerable} confirmed broken-access findings ({mix}) on {run.target}. "
        f"{card.operations_tested} operations cross-tested, {card.operations_skipped_public} skipped as public, "
        f"{card.denied} denied, {card.inconclusive} left inconclusive. "
        f"{card.requests_sent} requests in {card.duration_s:.1f}s."
    )


def _url(target: Target, path: str) -> str:
    return target.base_url.rstrip("/") + "/" + path.lstrip("/")
