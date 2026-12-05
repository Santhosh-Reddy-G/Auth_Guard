"""Phase 3. Build the matrix: someone else's object, this persona's session, expect a deny."""

from __future__ import annotations

import uuid
from urllib.parse import quote

from authguard.models import Operation, OwnedObject, Persona, TestCase
from authguard.safety import SAFE_METHODS

ANON = Persona(id="anon", label="Anonymous", role="anonymous", allow_cross_read=False)


def build_cases(
    operations: list[Operation],
    owned: list[OwnedObject],
    personas: list[Persona],
    *,
    state_changing: bool,
) -> list[TestCase]:
    by_resource: dict[str, list[Operation]] = {}
    for operation in operations:
        by_resource.setdefault(operation.resource_key, []).append(operation)
    attackers = [persona for persona in personas if persona.role != "admin" and not persona.allow_cross_read]
    cases: list[TestCase] = []
    for obj in owned:
        siblings = by_resource.get(obj.resource_key, [])
        for operation in siblings:
            if operation.method in SAFE_METHODS:
                if operation.id not in {obj.operation_id, operation.id}:
                    pass
                if not operation.id_params:
                    continue
                if operation.resource_key != obj.resource_key:
                    continue
                # Only the operation that actually seeded this object, plus
                # state-changing siblings when the run opted in.
                if operation.id != obj.operation_id and operation.method in SAFE_METHODS:
                    continue
            else:
                if not state_changing or not obj.created_by_tool:
                    continue
                if not operation.id_params:
                    continue
            path, query = materialise(operation, obj.param_values)
            if path is None:
                continue
            body = None
            if operation.method in {"PUT", "PATCH", "POST"}:
                body = {"note": "authguard-ownership-probe"}
            for attacker in attackers:
                if attacker.id == obj.persona_id:
                    continue
                cases.append(_case(operation, path, query, body, attacker.id, obj))
            cases.append(_case(operation, path, query, body, ANON.id, obj))
    return cases


def _case(operation, path, query, body, attacker: str, obj: OwnedObject) -> TestCase:
    return TestCase(
        id=uuid.uuid4().hex[:12],
        operation_id=operation.id,
        method=operation.method,
        path_template=operation.path_template,
        url_path=path,
        query=query,
        json_body=body,
        as_persona=attacker,
        owner_persona=obj.persona_id,
        object_id=obj.object_id,
        identifying_fields=obj.identifying_fields,
        created_by_tool=obj.created_by_tool,
    )


def materialise(operation: Operation, values: dict[str, str]) -> tuple[str | None, dict[str, str]]:
    path = operation.path_template
    query: dict[str, str] = {}
    for param in operation.params:
        if param.name not in values:
            continue
        if param.location == "query" and param.is_identifier:
            query[param.name] = values[param.name]
    for name, value in values.items():
        token = "{" + name + "}"
        if token in path:
            path = path.replace(token, quote(str(value), safe=""))
    if "{" in path and "}" in path:
        return None, {}
    return path, query


def scope_rows(operations: list[Operation], base_url: str, *, state_changing: bool) -> list[dict[str, str]]:
    rows = []
    for operation in operations:
        if operation.method not in SAFE_METHODS and not state_changing:
            continue
        if operation.method == "DELETE":
            continue
        rows.append(
            {
                "method": operation.method,
                "path": operation.path_template,
                "host": base_url,
                "identifiers": ", ".join(operation.id_params) or "—",
            }
        )
    return rows
