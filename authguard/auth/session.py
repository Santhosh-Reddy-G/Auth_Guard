"""Phase 2. One httpx client per persona, so cookies and tokens never mix."""

from __future__ import annotations

from typing import Any

import httpx

from authguard.models import Persona, Target
from authguard.safety import Gate

USER_AGENT = "AuthGuard/0.1 (+local-authorized-test)"


class AuthError(RuntimeError):
    pass


def _dig(payload: Any, path: str) -> Any:
    current = payload
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


class PersonaSession:
    def __init__(self, target: Target, persona: Persona, gate: Gate) -> None:
        self.target = target
        self.persona = persona
        self.gate = gate
        self.token: str | None = None
        self.client = httpx.AsyncClient(
            timeout=httpx.Timeout(target.request_timeout_s),
            follow_redirects=False,
            headers={
                "User-Agent": USER_AGENT,
                "X-AuthGuard": "authorized-scan",
                "Accept": "application/json, text/plain;q=0.9",
            },
        )

    async def aclose(self) -> None:
        await self.client.aclose()

    async def login(self) -> None:
        recipe = self.persona.login
        if self.persona.role == "anonymous" or recipe is None:
            return
        if recipe.type == "token":
            if not recipe.token:
                raise AuthError(f"Persona {self.persona.id} has an empty pre-supplied token.")
            self.token = recipe.token
            self.client.headers[recipe.header] = f"{recipe.prefix}{recipe.token}"
            return
        if recipe.type == "api_key":
            if not recipe.api_key:
                raise AuthError(f"Persona {self.persona.id} has an empty API key.")
            self.client.headers[recipe.header] = recipe.api_key
            return
        url = _join(self.target.base_url, recipe.path)
        kwargs: dict[str, Any] = {}
        if recipe.json_body is not None:
            kwargs["json"] = recipe.json_body
        if recipe.form is not None:
            kwargs["data"] = recipe.form
        response = await self.gate.send(
            self.client,
            recipe.method,
            url,
            setup=True,
            **kwargs,
        )
        if response.status_code >= 400:
            raise AuthError(
                f"Login failed for {self.persona.label}: HTTP {response.status_code}."
            )
        if recipe.type == "bearer":
            try:
                payload = response.json()
            except Exception as exc:
                raise AuthError(f"Login for {self.persona.label} did not return JSON.") from exc
            token = _dig(payload, recipe.token_path)
            if not isinstance(token, str) or not token:
                raise AuthError(
                    f"Login for {self.persona.label} has no token at '{recipe.token_path}'."
                )
            self.token = token
            self.client.headers[recipe.header] = f"{recipe.prefix}{token}"
            if recipe.cookie_name:
                self.client.cookies.set(recipe.cookie_name, token)
        # cookie sessions: httpx stored Set-Cookie on this client alone.

    async def probe(self) -> httpx.Response:
        url = _join(self.target.base_url, self.target.probe_path)
        response = await self.request("GET", url)
        if response.status_code == 401:
            await self.login()
            response = await self.request("GET", url)
        return response

    async def assert_identity(self) -> None:
        if self.persona.role == "anonymous":
            return
        response = await self.probe()
        if response.status_code >= 400:
            raise AuthError(
                f"{self.persona.label} failed the liveness probe at {self.target.probe_path} "
                f"(HTTP {response.status_code}). Aborting rather than reporting noise."
            )
        expected = self.persona.username or self.persona.id
        try:
            body = response.json()
        except Exception as exc:
            raise AuthError(f"{self.persona.label} probe was not JSON.") from exc
        observed = _dig(body, self.target.identity_field) if isinstance(body, dict) else None
        if str(observed) != str(expected):
            raise AuthError(
                f"Identity invariant failed for {self.persona.label}: "
                f"{self.target.identity_field} is {observed!r}, expected {expected!r}. "
                "Aborting the run."
            )

    async def request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        try:
            response = await self.gate.send(self.client, method, url, **kwargs)
        except httpx.TransportError:
            response = await self.gate.send(self.client, method, url, **kwargs)
        if response.status_code == 401 and self.persona.role != "anonymous" and self.persona.login:
            await self.login()
            response = await self.gate.send(self.client, method, url, **kwargs)
        return response


def _join(base: str, path: str) -> str:
    if path.startswith("http://") or path.startswith("https://"):
        return path
    return base.rstrip("/") + "/" + path.lstrip("/")
