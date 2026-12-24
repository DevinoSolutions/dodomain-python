"""``one_click_via`` on the domain check and ``completed_via`` on session reads."""

from __future__ import annotations

from typing import Any, get_args

import pytest

from dodomain import ConnectMechanism, InvalidResponseError
from dodomain.models import CheckDomainResult, IntegratorSession, PublicSession

from .helpers import CHECK_DOMAIN_RESPONSE, INTEGRATOR_SESSION_RESPONSE, PUBLIC_SESSION_RESPONSE

CASES: list[tuple[Any, dict[str, Any], str, str]] = [
    (CheckDomainResult, CHECK_DOMAIN_RESPONSE, "oneClickVia", "one_click_via"),
    (PublicSession, PUBLIC_SESSION_RESPONSE, "completedVia", "completed_via"),
    (IntegratorSession, INTEGRATOR_SESSION_RESPONSE, "completedVia", "completed_via"),
]


@pytest.mark.parametrize(("model", "body", "wire", "attribute"), CASES)
@pytest.mark.parametrize("value", [*get_args(ConnectMechanism), "a_future_mechanism", None])
def test_the_mechanism_is_read_as_sent(
    model: Any, body: dict[str, Any], wire: str, attribute: str, value: str | None
) -> None:
    assert getattr(model._from_api({**body, wire: value}), attribute) == value


@pytest.mark.parametrize(("model", "body", "wire", "attribute"), CASES)
def test_a_body_from_an_older_server_reads_none(
    model: Any, body: dict[str, Any], wire: str, attribute: str
) -> None:
    legacy = {k: v for k, v in body.items() if k != wire}
    assert getattr(model._from_api(legacy), attribute) is None


@pytest.mark.parametrize(("model", "body", "wire", "attribute"), CASES)
def test_a_non_string_mechanism_is_contract_drift(
    model: Any, body: dict[str, Any], wire: str, attribute: str
) -> None:
    with pytest.raises(InvalidResponseError):
        model._from_api({**body, wire: 3})
