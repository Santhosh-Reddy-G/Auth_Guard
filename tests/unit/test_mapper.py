"""Unit tests for OpenAPI/HAR mappers and the optional AgentClient."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from authguard.agent.client import AgentClient
from authguard.config import load_targets
from authguard.engine.pipeline import _collection_for, bind_record
from authguard.mapper.har import load_har, templatize
from authguard.mapper.openapi import load_openapi, operations_from_spec
from authguard.models import Operation, Param


def test_openapi_mapper_extracts_id_params_and_skips_noise() -> None:
    spec = {
        "openapi": "3.0.0",
        "paths": {
            "/health": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/api/login": {"post": {"responses": {"200": {"description": "ok"}}}},
            "/api/orders/{order_id}": {
                "get": {
                    "parameters": [{"name": "order_id", "in": "path", "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "ok"}},
                }
            },
            "/api/countries": {"get": {"responses": {"200": {"description": "ok"}}}},
        },
    }
    ops = operations_from_spec(spec)
    ids = {op.id: op for op in ops}
    assert "GET /health" not in ids
    assert "POST /api/login" not in ids
    assert "GET /api/orders/{order_id}" in ids
    assert ids["GET /api/orders/{order_id}"].id_params == ["order_id"]
    assert ids["GET /api/countries"].id_params == []


def test_crapi_vehicle_mapping_uses_vehicle_list_uuid(monkeypatch) -> None:
    monkeypatch.setenv("ALICE_PASSWORD", "vulnshop-alice")
    monkeypatch.setenv("BOB_PASSWORD", "vulnshop-bob")

    _, targets = load_targets()
    target = targets["crapi"]
    operations = operations_from_spec(load_openapi(target.spec_url))
    collections = [operation for operation in operations if operation.method == "GET" and not operation.id_params]
    location = next(
        operation
        for operation in operations
        if operation.path_template == "/identity/api/v2/vehicle/{vehicleId}/location"
    )

    assert location.id_params == ["vehicleId"]
    assert _collection_for(location, collections, target).path_template == (
        "/identity/api/v2/vehicle/vehicles"
    )
    assert bind_record(
        location,
        {"uuid": "1929186d-8b67-4163-a208-de52a41f7301"},
        target.seed_id_fields[location.path_template],
    ) == {
        "object_id": "1929186d-8b67-4163-a208-de52a41f7301",
        "param_values": {"vehicleId": "1929186d-8b67-4163-a208-de52a41f7301"},
    }


def test_har_templatizer_and_loader(tmp_path: Path) -> None:
    template, params = templatize("/api/invoices/12345")
    assert template == "/api/invoices/{id}"
    assert [p.name for p in params] == ["id"]

    har = {
        "log": {
            "entries": [
                {"request": {"method": "GET", "url": "http://127.0.0.1:8090/api/orders/ord_1001"}},
                {"request": {"method": "GET", "url": "http://127.0.0.1:8090/api/orders/ord_2002"}},
            ]
        }
    }
    har_path = tmp_path / "sample.har"
    har_path.write_text(json.dumps(har), encoding="utf-8")
    ops = load_har(har_path)
    assert len(ops) == 1
    assert ops[0].path_template == "/api/orders/{id}"


def test_agent_disabled_gracefully_returns_none(tmp_path: Path) -> None:
    client = AgentClient(enabled=False, cache_path=tmp_path / "cache.json")
    assert not client.is_configured
    op = Operation(
        id="GET /api/items/{ref}",
        method="GET",
        path_template="/api/items/{ref}",
        params=[Param(name="ref", location="path", is_identifier=False)],
    )
    assert asyncio.run(client.classify_operation(op)) is None
