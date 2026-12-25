"""0.11.0: the prod `/v1` contract as of 2026-12-24, and `@dodomain/node` 0.12.0.

Three things the API ships that 0.10.0 did not read or send:

* ``nextStep`` on every keyless success (the keyless block of a create response
  and ``GET /api/v1/keyless``): what to do with the claim link, written for an
  agent to relay. It carries the claim link, so it never appears in ``repr()``.
* ``outcome: "address_conflict"`` and ``conflictingAddresses`` on a verify
  record. 0.10.0 pinned ``outcome`` to five values, so a verify that met an
  address conflict failed as a whole with ``InvalidResponseError``.
* ``customerRef`` on session create, the integrator's own id for the customer.
"""

from __future__ import annotations

import copy
import json
from datetime import datetime, timezone
from typing import Any

import httpx
import pytest
import respx

from dodomain import (
    ConflictingAddress,
    DnsRecord,
    DoDomain,
    InvalidRequestError,
    InvalidResponseError,
    KeylessAllowance,
    KeylessSessionInfo,
    KeylessStatus,
    VerifyRecord,
)
from tests.helpers import (
    CREATE_SESSION_RESPONSE,
    VERIFY_RESPONSE,
    api,
    make_async_client,
    make_client,
)

CNAME = DnsRecord(type="CNAME", host="app", value="cname.dodomain.io")
KEY = "dd_ks_parity_secret_key"
CLAIM = f"https://app.dodomain.io/claim/keyless#{KEY}"
NEXT_STEP = f"Give this link to the person the app is for, never to an end customer: {CLAIM}"
ALLOWANCE = {"limit": 10, "used": 0, "open": 1, "remaining": 9}


# ── keyless nextStep ────────────────────────────────────────────────────────


def _keyless_block(**extra: Any) -> dict[str, Any]:
    return {
        "appId": "app_keyless_1",
        "allowance": ALLOWANCE,
        "claimUrl": CLAIM,
        "unlock": "Claim it for 50 verified connections a month.",
        "docs": "https://dodomain.io/docs/getting-started#keyless-start",
        **extra,
    }


def test_the_keyless_block_reads_next_step_and_keeps_it_out_of_repr() -> None:
    info = KeylessSessionInfo._from_api(_keyless_block(nextStep=NEXT_STEP, key=KEY))
    assert info.next_step == NEXT_STEP
    assert KEY not in repr(info)


def test_keyless_status_reads_next_step_and_keeps_it_out_of_repr() -> None:
    status = KeylessStatus._from_api(
        {
            **_keyless_block(nextStep=NEXT_STEP),
            "createdAt": "2026-12-24T09:00:00.000Z",
            "lastUsedAt": None,
        }
    )
    assert status.next_step == NEXT_STEP
    assert KEY not in repr(status)


def test_a_keyless_body_from_before_next_step_still_parses_to_none() -> None:
    assert KeylessSessionInfo._from_api(_keyless_block()).next_step is None
    status = KeylessStatus._from_api(
        {**_keyless_block(), "createdAt": "2026-12-24T09:00:00.000Z", "lastUsedAt": None}
    )
    assert status.next_step is None


def test_a_non_string_next_step_is_contract_drift() -> None:
    with pytest.raises(InvalidResponseError):
        KeylessSessionInfo._from_api(_keyless_block(nextStep=42))


def test_positional_construction_of_the_keyless_models_keeps_working() -> None:
    allowance = KeylessAllowance(10, 0, 1, 9)
    info = KeylessSessionInfo("app_1", allowance, CLAIM, "unlock", "docs")
    assert info.next_step is None and info.key is None
    status = KeylessStatus(
        "app_1",
        allowance,
        CLAIM,
        "unlock",
        "docs",
        datetime(2026, 12, 24, tzinfo=timezone.utc),
        None,
    )
    assert status.next_step is None


# ── verify: address_conflict and conflictingAddresses ──────────────────────


def _conflict_record(**overrides: Any) -> dict[str, Any]:
    return {
        "fqdn": "customer.com",
        "type": "A",
        "present": False,
        "note": "Delete the A record 192.0.2.10 at customer.com: it was not requested.",
        "outcome": "address_conflict",
        "authoritativeFound": ["203.0.113.5", "192.0.2.10"],
        "publicFound": ["203.0.113.5", "192.0.2.10"],
        "conflictingAddresses": [
            {"type": "A", "value": "192.0.2.10"},
            {"type": "AAAA", "value": "2001:db8::1"},
        ],
        **overrides,
    }


@respx.mock
def test_verify_reads_an_address_conflict_and_the_addresses_to_delete() -> None:
    body = copy.deepcopy(VERIFY_RESPONSE)
    body["records"].append(_conflict_record())
    respx.post(api("/api/v1/sessions/tok_1/verify")).mock(
        return_value=httpx.Response(200, json=body)
    )
    with make_client() as client:
        result = client.sessions.verify("tok_1")
    conflict = result.records[2]
    assert conflict.outcome == "address_conflict"
    assert conflict.is_known_outcome is True
    assert conflict.present is False
    assert conflict.conflicting_addresses == (
        ConflictingAddress(type="A", value="192.0.2.10"),
        ConflictingAddress(type="AAAA", value="2001:db8::1"),
    )
    # Every other outcome carries none.
    assert result.records[0].conflicting_addresses == ()
    assert result.records[1].conflicting_addresses == ()


def test_an_outcome_this_build_does_not_know_parses_instead_of_failing_the_read() -> None:
    record = VerifyRecord._from_api(_conflict_record(outcome="some_future_outcome"))
    assert record.outcome == "some_future_outcome"
    assert record.is_known_outcome is False


@pytest.mark.parametrize("outcome", [None, "", 7])
def test_a_missing_empty_or_non_string_outcome_still_raises(outcome: object) -> None:
    payload = _conflict_record(outcome=outcome)
    if outcome is None:
        del payload["outcome"]
    with pytest.raises(InvalidResponseError):
        VerifyRecord._from_api(payload)


def test_a_malformed_conflicting_address_is_contract_drift() -> None:
    with pytest.raises(InvalidResponseError):
        VerifyRecord._from_api(_conflict_record(conflictingAddresses=[{"type": "A"}]))
    with pytest.raises(InvalidResponseError):
        VerifyRecord._from_api(_conflict_record(conflictingAddresses={"type": "A"}))


def test_an_address_family_the_api_adds_later_parses() -> None:
    record = VerifyRecord._from_api(
        _conflict_record(conflictingAddresses=[{"type": "HTTPS", "value": "1 . alpn=h2"}])
    )
    assert record.conflicting_addresses[0].type == "HTTPS"


# ── sessions.create(customer_ref=...) ───────────────────────────────────────


@respx.mock
def test_create_sends_the_customer_ref() -> None:
    route = respx.post(api("/api/v1/sessions")).mock(
        return_value=httpx.Response(200, json=CREATE_SESSION_RESPONSE)
    )
    with make_client() as client:
        client.sessions.create(domain="app.customer.com", records=[CNAME], customer_ref="cus_123")
    assert json.loads(route.calls[0].request.content)["customerRef"] == "cus_123"


@respx.mock
def test_create_without_a_customer_ref_sends_none() -> None:
    route = respx.post(api("/api/v1/sessions")).mock(
        return_value=httpx.Response(200, json=CREATE_SESSION_RESPONSE)
    )
    with make_client() as client:
        client.sessions.create(domain="app.customer.com", records=[CNAME])
    assert "customerRef" not in json.loads(route.calls[0].request.content)


@respx.mock
async def test_the_async_client_sends_the_customer_ref_too() -> None:
    route = respx.post(api("/api/v1/sessions")).mock(
        return_value=httpx.Response(200, json=CREATE_SESSION_RESPONSE)
    )
    async with make_async_client() as client:
        await client.sessions.create(
            domain="app.customer.com", records=[CNAME], customer_ref="acme-42"
        )
    assert json.loads(route.calls[0].request.content)["customerRef"] == "acme-42"


@pytest.mark.parametrize(
    "customer_ref",
    ["cus_123", "acme-42", "a", "550e8400-e29b-41d4-a716-446655440000", "org:7.team_1", "x" * 64],
)
@respx.mock
def test_create_accepts_every_id_shape_the_api_does(customer_ref: str) -> None:
    route = respx.post(api("/api/v1/sessions")).mock(
        return_value=httpx.Response(200, json=CREATE_SESSION_RESPONSE)
    )
    with make_client() as client:
        client.sessions.create(
            domain="app.customer.com", records=[CNAME], customer_ref=customer_ref
        )
    assert json.loads(route.calls[0].request.content)["customerRef"] == customer_ref


@pytest.mark.parametrize(
    ("customer_ref", "message"),
    [
        ("", "customerRef must be an id"),
        ("jane@acme.com", "customerRef must be an id"),
        ("Jane Doe", "customerRef must be an id"),
        ("_leading", "customerRef must be an id"),
        ("cus_123\n", "customerRef must be an id"),
        ("x" * 65, "customerRef is too long (64 characters max)."),
        (42, "customer_ref must be a string."),
    ],
)
def test_create_refuses_a_customer_ref_the_api_would_before_any_request(
    customer_ref: object, message: str
) -> None:
    with make_client() as client, pytest.raises(InvalidRequestError) as caught:
        client.sessions.create(
            domain="app.customer.com",
            records=[CNAME],
            customer_ref=customer_ref,  # type: ignore[arg-type]
        )
    assert caught.value.status_code == 0
    assert message in str(caught.value)


def test_a_keyless_create_sends_the_customer_ref() -> None:
    seen: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json={
                **CREATE_SESSION_RESPONSE,
                "keyless": _keyless_block(nextStep=NEXT_STEP),
            },
        )

    with respx.mock(assert_all_called=False) as router:
        router.post(api("/api/v1/keyless/sessions")).mock(side_effect=answer)
        with DoDomain(keyless=True, keyless_key=KEY, http_client=httpx.Client()) as client:
            session = client.sessions.create(
                domain="acme.com", records=[CNAME], customer_ref="cus_9"
            )
    assert json.loads(seen[0].content)["customerRef"] == "cus_9"
    assert session.keyless is not None
    assert session.keyless.next_step == NEXT_STEP
    assert KEY not in repr(session)
