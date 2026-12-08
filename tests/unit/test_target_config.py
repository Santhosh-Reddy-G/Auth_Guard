from __future__ import annotations

from authguard.config import load_targets


def test_juiceshop_uses_seeded_personas_and_separate_passwords(monkeypatch) -> None:
    monkeypatch.setenv("ALICE_PASSWORD", "vulnshop-alice")
    monkeypatch.setenv("BOB_PASSWORD", "vulnshop-bob")
    monkeypatch.setenv("JUICESHOP_JIM_PASSWORD", "custom-jim")
    monkeypatch.setenv("JUICESHOP_BENDER_PASSWORD", "custom-bender")

    _, targets = load_targets()
    personas = {persona.id: persona for persona in targets["juiceshop"].personas}

    assert personas["jim"].username == "jim@juice-sh.op"
    assert personas["jim"].login is not None
    assert personas["jim"].login.json_body == {
        "email": "jim@juice-sh.op",
        "password": "custom-jim",
    }
    assert personas["bender"].username == "bender@juice-sh.op"
    assert personas["bender"].login is not None
    assert personas["bender"].login.json_body == {
        "email": "bender@juice-sh.op",
        "password": "custom-bender",
    }


def test_vampi_uses_bootstrapped_local_persona_passwords(monkeypatch) -> None:
    monkeypatch.setenv("ALICE_PASSWORD", "vulnshop-alice")
    monkeypatch.setenv("BOB_PASSWORD", "vulnshop-bob")
    monkeypatch.setenv("VAMPI_ALICE_PASSWORD", "custom-vampi-alice")
    monkeypatch.setenv("VAMPI_BOB_PASSWORD", "custom-vampi-bob")

    _, targets = load_targets()
    personas = {persona.id: persona for persona in targets["vampi"].personas}

    assert personas["alice"].login is not None
    assert personas["alice"].login.json_body == {
        "username": "alice",
        "password": "custom-vampi-alice",
    }
    assert personas["bob"].login is not None
    assert personas["bob"].login.json_body == {
        "username": "bob",
        "password": "custom-vampi-bob",
    }


def test_crapi_uses_local_two_user_vehicle_setup(monkeypatch) -> None:
    monkeypatch.setenv("ALICE_PASSWORD", "vulnshop-alice")
    monkeypatch.setenv("BOB_PASSWORD", "vulnshop-bob")
    monkeypatch.setenv("CRAPI_BASE", "http://crapi-web")
    monkeypatch.setenv("CRAPI_ALICE_EMAIL", "alice@crapi.local")
    monkeypatch.setenv("CRAPI_ALICE_PASSWORD", "alice-test-pass")
    monkeypatch.setenv("CRAPI_BOB_EMAIL", "bob@crapi.local")
    monkeypatch.setenv("CRAPI_BOB_PASSWORD", "bob-test-pass")

    _, targets = load_targets()
    target = targets["crapi"]
    personas = {persona.id: persona for persona in target.personas}

    assert target.base_url == "http://crapi-web"
    assert target.allow_state_changing is False
    assert target.probe_path == "/identity/api/v2/user/dashboard"
    assert target.identity_field == "email"
    assert target.seed_collections == {
        "/identity/api/v2/vehicle/{vehicleId}/location": "/identity/api/v2/vehicle/vehicles"
    }
    assert target.seed_id_fields == {
        "/identity/api/v2/vehicle/{vehicleId}/location": {"vehicleId": "uuid"}
    }
    assert personas["alice"].username == "alice@crapi.local"
    assert personas["alice"].login is not None
    assert personas["alice"].login.json_body == {
        "email": "alice@crapi.local",
        "password": "alice-test-pass",
    }
    assert personas["bob"].username == "bob@crapi.local"
    assert personas["bob"].login is not None
    assert personas["bob"].login.json_body == {
        "email": "bob@crapi.local",
        "password": "bob-test-pass",
    }
