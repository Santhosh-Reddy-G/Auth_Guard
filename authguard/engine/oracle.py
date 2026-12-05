"""Phase 4. The verdict ladder. A bug is a bug only when the other user's data comes back."""

from __future__ import annotations

from authguard.engine.fields import DISTINCTIVE_RE, EMAIL_RE, is_soft_error, value_present
from authguard.models import Evidence, Severity, Verdict


def judge(
    *,
    status: int,
    body: object,
    body_text: str,
    shape: str,
    owner_fields: dict[str, str],
    attacker_values: set[str],
    deny_statuses: set[int],
    deny_shapes: set[str],
    method: str,
    path_template: str,
    attacker_is_anonymous: bool,
) -> tuple[Verdict, Severity | None, dict[str, str], list[Evidence]]:
    evidence: list[Evidence] = []
    if deny_statuses or deny_shapes:
        evidence.append(
            Evidence(
                signal="deny_fingerprint",
                detail=(
                    "Correctly-denied baseline for this operation: "
                    f"statuses {sorted(deny_statuses) or 'n/a'}, "
                    f"{len(deny_shapes)} body shape(s)."
                ),
            )
        )
    else:
        evidence.append(
            Evidence(
                signal="deny_fingerprint",
                detail="No deny baseline was captured for this operation.",
            )
        )

    leaked = {
        key: value
        for key, value in owner_fields.items()
        if value not in attacker_values and value_present(body, value)
    }
    distinctive = {
        key: value
        for key, value in leaked.items()
        if DISTINCTIVE_RE.search(key) or EMAIL_RE.match(value)
    }
    # The identifier we sent is a weak signal on its own: error pages echo it.
    lookup_only = bool(leaked) and not distinctive and len(leaked) < 2

    if owner_fields:
        shown = ", ".join(f"{key}={value}" for key, value in list(owner_fields.items())[:4])
        evidence.append(
            Evidence(
                signal="owner_baseline",
                detail=f"Owner's authorised object is identified by {shown}.",
            )
        )

    success = 200 <= status < 300
    soft = is_soft_error(status, body, body_text)
    matches_deny = status in deny_statuses and (not deny_shapes or shape in deny_shapes) and not distinctive

    if success and distinctive and not lookup_only:
        evidence.append(
            Evidence(
                signal="content_match",
                detail="The cross-test response carried the owner's distinctive fields: "
                + ", ".join(distinctive.keys())
                + ".",
            )
        )
        evidence.append(
            Evidence(
                signal="not_attacker_data",
                detail="Those values are not the attacker's own baseline.",
            )
        )
        return (
            Verdict.vulnerable,
            _severity(method, path_template, attacker_is_anonymous, full_object=True),
            distinctive,
            evidence,
        )

    if success and len(leaked) >= 2:
        evidence.append(
            Evidence(
                signal="content_match",
                detail="Several owner-specific fields matched: " + ", ".join(leaked.keys()) + ".",
            )
        )
        return (
            Verdict.vulnerable,
            _severity(method, path_template, attacker_is_anonymous, full_object=True),
            leaked,
            evidence,
        )

    if matches_deny:
        evidence.append(
            Evidence(
                signal="deny_match",
                detail=f"Response status {status} matches the deny fingerprint and no owner field leaked.",
            )
        )
        return Verdict.denied, None, {}, evidence

    if soft or lookup_only:
        evidence.append(
            Evidence(
                signal="soft_or_ambiguous",
                detail="Success status without the owner's distinctive fields, or an echoed identifier only. "
                "Left for a person. Not reported as a bug.",
            )
        )
        return Verdict.inconclusive, None, {}, evidence

    if success:
        evidence.append(
            Evidence(
                signal="soft_or_ambiguous",
                detail="HTTP 200 did not contain the owner's identifying fields.",
            )
        )
        return Verdict.inconclusive, None, {}, evidence

    if status >= 400:
        evidence.append(
            Evidence(
                signal="deny_match",
                detail=f"HTTP {status} with no owner content. Treated as denied.",
            )
        )
        return Verdict.denied, None, {}, evidence

    evidence.append(Evidence(signal="soft_or_ambiguous", detail="Response did not fit the ladder."))
    return Verdict.inconclusive, None, {}, evidence


def _severity(
    method: str,
    path_template: str,
    attacker_is_anonymous: bool,
    *,
    full_object: bool,
) -> Severity:
    if method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
        return Severity.critical
    if "/admin" in path_template.lower():
        return Severity.critical
    if attacker_is_anonymous:
        return Severity.medium if full_object else Severity.low
    if full_object:
        return Severity.high
    return Severity.low
