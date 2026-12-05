"""Unit tests for the deterministic verdict ladder and identifying-field extraction."""

from __future__ import annotations

from authguard.engine.fields import identifying_fields, shape_of
from authguard.engine.oracle import judge
from authguard.models import Severity, Verdict


def test_clean_vulnerable_with_distinctive_fields() -> None:
    body = {"id": "ord_alice_1", "order_no": "A-1001", "email": "alice@vulnshop.test"}
    verdict, severity, leaked, evidence = judge(
        status=200,
        body=body,
        body_text='{"id": "ord_alice_1", "order_no": "A-1001", "email": "alice@vulnshop.test"}',
        shape=shape_of(200, body),
        owner_fields={"id": "ord_alice_1", "order_no": "A-1001", "email": "alice@vulnshop.test"},
        attacker_values={"ord_bob_2", "B-2002", "bob@vulnshop.test"},
        deny_statuses={403, 404},
        deny_shapes={shape_of(404, {"detail": "not found"})},
        method="GET",
        path_template="/api/orders/{object_id}",
        attacker_is_anonymous=False,
    )
    assert verdict == Verdict.vulnerable
    assert severity == Severity.high
    assert "email" in leaked
    assert any(e.signal == "content_match" for e in evidence)


def test_correctly_denied_matches_fingerprint() -> None:
    deny_body = {"detail": "Not your document"}
    deny_shape = shape_of(403, deny_body)
    verdict, severity, leaked, _ = judge(
        status=403,
        body=deny_body,
        body_text='{"detail": "Not your document"}',
        shape=deny_shape,
        owner_fields={"id": "doc_alice_1", "email": "alice@vulnshop.test"},
        attacker_values={"doc_bob_1", "bob@vulnshop.test"},
        deny_statuses={403, 404},
        deny_shapes={deny_shape},
        method="GET",
        path_template="/api/documents/{object_id}",
        attacker_is_anonymous=False,
    )
    assert verdict == Verdict.denied
    assert severity is None
    assert leaked == {}


def test_soft_200_error_is_inconclusive() -> None:
    body = {"error": "Ticket unavailable", "code": "SOFT_DENY"}
    verdict, severity, leaked, _ = judge(
        status=200,
        body=body,
        body_text='{"error": "Ticket unavailable", "code": "SOFT_DENY"}',
        shape=shape_of(200, body),
        owner_fields={"id": "tkt_alice_1", "email": "alice@vulnshop.test"},
        attacker_values={"tkt_bob_1", "bob@vulnshop.test"},
        deny_statuses={404},
        deny_shapes={shape_of(404, {"detail": "not found"})},
        method="GET",
        path_template="/api/tickets/{object_id}",
        attacker_is_anonymous=False,
    )
    assert verdict == Verdict.inconclusive
    assert severity is None
    assert leaked == {}


def test_bob_gets_bobs_own_data_is_not_vulnerable() -> None:
    bob_body = {"id": "note_bob", "email": "bob@vulnshop.test", "text": "Bob note"}
    verdict, severity, leaked, _ = judge(
        status=200,
        body=bob_body,
        body_text='{"id": "note_bob", "email": "bob@vulnshop.test"}',
        shape=shape_of(200, bob_body),
        owner_fields={"id": "note_alice", "email": "alice@vulnshop.test"},
        attacker_values={"note_bob", "bob@vulnshop.test"},
        deny_statuses={401},
        deny_shapes=set(),
        method="GET",
        path_template="/api/notifications",
        attacker_is_anonymous=False,
    )
    assert verdict == Verdict.inconclusive
    assert severity is None
    assert leaked == {}


def test_echoed_id_only_is_inconclusive() -> None:
    body = {"requested_id": "ord_alice_1", "status": "ok"}
    verdict, severity, _, _ = judge(
        status=200,
        body=body,
        body_text='{"requested_id": "ord_alice_1", "status": "ok"}',
        shape=shape_of(200, body),
        owner_fields={"id": "ord_alice_1", "email": "alice@vulnshop.test"},
        attacker_values={"ord_bob_2", "bob@vulnshop.test"},
        deny_statuses={404},
        deny_shapes=set(),
        method="GET",
        path_template="/api/orders/{object_id}",
        attacker_is_anonymous=False,
    )
    assert verdict == Verdict.inconclusive
    assert severity is None


def test_severity_rubric_write_and_admin_and_anon() -> None:
    body = {"id": "ord_alice_1", "email": "alice@vulnshop.test"}
    _, sev_write, _, _ = judge(
        status=200,
        body=body,
        body_text="",
        shape=shape_of(200, body),
        owner_fields=body,
        attacker_values=set(),
        deny_statuses={404},
        deny_shapes=set(),
        method="PATCH",
        path_template="/api/orders/{object_id}",
        attacker_is_anonymous=False,
    )
    assert sev_write == Severity.critical

    _, sev_admin, _, _ = judge(
        status=200,
        body=body,
        body_text="",
        shape=shape_of(200, body),
        owner_fields=body,
        attacker_values=set(),
        deny_statuses={404},
        deny_shapes=set(),
        method="GET",
        path_template="/api/admin/export/{user_id}",
        attacker_is_anonymous=False,
    )
    assert sev_admin == Severity.critical

    _, sev_anon, _, _ = judge(
        status=200,
        body=body,
        body_text="",
        shape=shape_of(200, body),
        owner_fields=body,
        attacker_values=set(),
        deny_statuses={404},
        deny_shapes=set(),
        method="GET",
        path_template="/api/users/{user_id}",
        attacker_is_anonymous=True,
    )
    assert sev_anon == Severity.medium


def test_identifying_fields_diffs_owners() -> None:
    alice = {"id": "ord_1", "email": "alice@example.com", "currency": "USD"}
    bob = {"id": "ord_2", "email": "bob@example.com", "currency": "USD"}
    fields = identifying_fields(alice, bob)
    assert "email" in fields
    assert "id" in fields
    assert "currency" not in fields
