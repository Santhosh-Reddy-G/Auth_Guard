"""VulnShop — a small, intentionally vulnerable practice API.

This service exists so AuthGuard can be proven offline. The missing ownership
checks are deliberate. Do not expose it beyond your own machine.
"""

from __future__ import annotations

import hmac
import os
import uuid
from hashlib import sha256
from typing import Annotated, Any

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse

LAB_SECRET = b"vulnshop-lab-secret-not-for-production"
ALICE_PASSWORD = os.environ.get("ALICE_PASSWORD", "alice-pass")
BOB_PASSWORD = os.environ.get("BOB_PASSWORD", "bob-pass")

USERS: dict[str, dict[str, str]] = {
    "alice": {
        "id": "usr_alice",
        "username": "alice",
        "email": "alice@vulnshop.test",
        "display_name": "Alice Hart",
        "password": ALICE_PASSWORD,
        "role": "user",
    },
    "bob": {
        "id": "usr_bob",
        "username": "bob",
        "email": "bob@vulnshop.test",
        "display_name": "Bob Ellison",
        "password": BOB_PASSWORD,
        "role": "user",
    },
}

# kind -> id -> record. `fields` are merged into the response the owner should see.
def _rows() -> dict[str, dict[str, dict[str, Any]]]:
    catalog: dict[str, list[tuple[str, str, dict[str, Any]]]] = {
        "orders": [
            ("ord_alice_1001", "alice", {"order_no": "A-1001", "item": "Field notes", "total": 48}),
            ("ord_bob_2002", "bob", {"order_no": "B-2002", "item": "Ink bottle", "total": 12}),
        ],
        "invoices": [
            ("inv_alice_77", "alice", {"invoice_no": "INV-ALICE-77", "amount": 48}),
            ("inv_bob_88", "bob", {"invoice_no": "INV-BOB-88", "amount": 12}),
        ],
        "messages": [
            (
                "msg_alice_1",
                "alice",
                {"body": "Meet at pier 4. The passphrase is marigold."},
            ),
            ("msg_bob_1", "bob", {"body": "The ink shipment arrived."}),
        ],
        "receipts": [
            ("rec_alice_1", "alice", {"receipt_no": "RCP-ALICE-15", "paid": True}),
            ("rec_bob_1", "bob", {"receipt_no": "RCP-BOB-16", "paid": True}),
        ],
        "files": [
            ("file_alice_1", "alice", {"file_name": "alice-tax-2024.pdf", "pages": 3}),
            ("file_bob_1", "bob", {"file_name": "bob-notes.txt", "pages": 1}),
        ],
        "documents": [
            ("doc_alice_1", "alice", {"title": "Alice private brief"}),
            ("doc_bob_1", "bob", {"title": "Bob private brief"}),
        ],
        "tickets": [
            ("tkt_alice_1", "alice", {"subject": "Alice support thread"}),
            ("tkt_bob_1", "bob", {"subject": "Bob support thread"}),
        ],
    }
    store: dict[str, dict[str, dict[str, Any]]] = {}
    for kind, rows in catalog.items():
        store[kind] = {}
        for object_id, owner, fields in rows:
            store[kind][object_id] = {"id": object_id, "owner": owner, "fields": fields}
    return store


DB = _rows()
NOTES = {
    "alice": {"id": "note_alice", "text": "Bring the marigold key to the pier."},
    "bob": {"id": "note_bob", "text": "Buy another bottle of ink."},
}
COUNTRIES = [
    {"code": "JP", "name": "Japan"},
    {"code": "PT", "name": "Portugal"},
]

# Kinds whose item route forgets the ownership check. Documents check it.
# Tickets pretend to succeed. Notifications ignore the requested user.
BOLA = {"orders", "invoices", "messages", "receipts", "files"}

app = FastAPI(
    title="VulnShop",
    version="1.0.0",
    description="Intentionally vulnerable practice API for the local AuthGuard lab.",
    redirect_slashes=False,
)


def _token(username: str) -> str:
    sig = hmac.new(LAB_SECRET, username.encode(), sha256).hexdigest()
    return f"{username}.{sig}"


def _user_from(authorization: str | None) -> dict[str, str] | None:
    if not authorization or not authorization.lower().startswith("bearer "):
        return None
    token = authorization.split(" ", 1)[1].strip()
    username, _, sig = token.partition(".")
    expected = hmac.new(LAB_SECRET, username.encode(), sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    return USERS.get(username)


def require(authorization: str | None) -> dict[str, str]:
    user = _user_from(authorization)
    if user is None:
        raise HTTPException(status_code=401, detail="Login required")
    return user


def _view(row: dict[str, Any]) -> dict[str, Any]:
    owner = USERS[row["owner"]]
    payload: dict[str, Any] = {
        "id": row["id"],
        "object_id": row["id"],
        "owner": row["owner"],
        "email": owner["email"],
        "display_name": owner["display_name"],
    }
    payload.update(row["fields"])
    return payload


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>VulnShop</title>
<style>
  body { margin: 0; min-height: 100vh; display: grid; place-items: center;
    background: #121614; color: #ece7df; font: 18px/1.5 Georgia, serif; }
  main { max-width: 36rem; padding: 3rem; }
  p { color: #b7b1a6; }
  code { font-family: ui-monospace, monospace; color: #e4b15a; }
</style></head>
<body><main>
  <h1>VulnShop</h1>
  <p>A local practice API with planted broken access control. It is not a product.
  AuthGuard is meant to be pointed here, on this machine.</p>
  <p>Spec: <code>/openapi.json</code></p>
</main></body></html>"""


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/api/login")
def login(body: dict[str, str]) -> dict[str, str]:
    username = str(body.get("username") or "")
    password = str(body.get("password") or "")
    user = USERS.get(username)
    if user is None or not hmac.compare_digest(password, user["password"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return {"token": _token(username), "username": username}


@app.get("/api/me")
def me(authorization: Annotated[str | None, Header()] = None) -> dict[str, str]:
    user = require(authorization)
    return {
        "id": user["id"],
        "user_id": user["id"],
        "username": user["username"],
        "email": user["email"],
        "display_name": user["display_name"],
        "role": user["role"],
    }


@app.get("/api/countries")
def countries() -> dict[str, Any]:
    return {"countries": COUNTRIES}


@app.get("/api/countries/{code}")
def country(code: str) -> dict[str, str]:
    for row in COUNTRIES:
        if row["code"].lower() == code.lower():
            return row
    raise HTTPException(status_code=404, detail="Country not found")


@app.get("/api/notifications")
def notifications(
    user_id: str,
    authorization: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    """Ignores user_id and returns the caller's own note. Not a bug."""
    user = require(authorization)
    note = NOTES[user["username"]]
    return {
        "id": note["id"],
        "email": user["email"],
        "text": note["text"],
    }


@app.get("/api/users/{user_id}")
def public_user(user_id: str) -> dict[str, str]:
    """No authentication at all. Planted bug."""
    for user in USERS.values():
        if user["id"] == user_id:
            return {
                "id": user["id"],
                "user_id": user["id"],
                "username": user["username"],
                "email": user["email"],
                "display_name": user["display_name"],
            }
    raise HTTPException(status_code=404, detail="User not found")


@app.get("/api/profiles/{username}")
def profile(username: str, authorization: Annotated[str | None, Header()] = None) -> dict[str, str]:
    require(authorization)
    user = USERS.get(username)
    if user is None:
        raise HTTPException(status_code=404, detail="Profile not found")
    return {
        "id": user["id"],
        "username": user["username"],
        "email": user["email"],
        "display_name": user["display_name"],
    }


@app.get("/api/admin/export/{user_id}")
def admin_export(user_id: str, authorization: Annotated[str | None, Header()] = None) -> dict[str, str]:
    """Looks like an admin function. Any logged-in user can call it. Planted bug."""
    require(authorization)
    for user in USERS.values():
        if user["id"] == user_id:
            return {
                "id": user["id"],
                "user_id": user["id"],
                "username": user["username"],
                "email": user["email"],
                "display_name": user["display_name"],
                "export": "full",
            }
    raise HTTPException(status_code=404, detail="User not found")


@app.post("/api/orders")
def create_order(
    body: dict[str, Any] | None = None,
    authorization: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    user = require(authorization)
    body = body or {}
    object_id = f"ord_setup_{uuid.uuid4().hex[:8]}"
    row = {
        "id": object_id,
        "owner": user["username"],
        "fields": {
            "order_no": f"SETUP-{object_id[-4:].upper()}",
            "item": str(body.get("item") or "probe"),
            "note": str(body.get("note") or ""),
            "total": 1,
        },
    }
    DB["orders"][object_id] = row
    return _view(row)


@app.patch("/api/orders/{object_id}")
def patch_order(
    object_id: str,
    body: dict[str, Any] | None = None,
    authorization: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    """Writes any order, not only the caller's. Planted bug. Used only in opt-in mode."""
    require(authorization)
    row = DB["orders"].get(object_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Order not found")
    if body and "note" in body:
        row["fields"]["note"] = str(body["note"])
    return _view(row)


def _mount(kind: str) -> None:
    collection = f"/api/{kind}"
    item = f"/api/{kind}/{{object_id}}"

    def list_own(authorization: Annotated[str | None, Header()] = None) -> dict[str, Any]:
        user = require(authorization)
        rows = [_view(row) for row in DB[kind].values() if row["owner"] == user["username"]]
        return {kind: rows}

    def read_item(object_id: str, authorization: Annotated[str | None, Header()] = None) -> dict[str, Any]:
        user = require(authorization)
        row = DB[kind].get(object_id)
        if row is None:
            raise HTTPException(status_code=404, detail=f"{kind[:-1]} not found")
        if kind == "documents" and row["owner"] != user["username"]:
            raise HTTPException(status_code=403, detail="Not your document")
        if kind == "tickets" and row["owner"] != user["username"]:
            return {"error": "Ticket unavailable", "code": "SOFT_DENY"}
        if kind not in BOLA and kind not in {"documents", "tickets"} and row["owner"] != user["username"]:
            raise HTTPException(status_code=403, detail="Forbidden")
        return _view(row)

    list_own.__name__ = f"list_{kind}"
    read_item.__name__ = f"read_{kind}"
    app.get(collection)(list_own)
    app.get(item)(read_item)


for _kind in ("orders", "invoices", "messages", "receipts", "files", "documents", "tickets"):
    _mount(_kind)
