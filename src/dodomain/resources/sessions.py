"""Connect sessions — the heart of the API.

``create`` and ``get`` are authenticated with your app secret key. The other three
(``retrieve``, ``detect``, ``verify``) are **token-public**: the session token in
the path *is* the capability, and they are called with no ``Authorization``
header at all, so a browser or a customer-side process can drive the flow.

``retrieve`` and ``get`` share one server path with two arms, discriminated by the
shape of the segment — a ``dd_sess_`` token gets the public shape, a session id
gets the integrator shape — and this SDK keeps them as two methods rather than one
overloaded call, because they differ in credential, in return type, and in what
they do to an expired session. See :meth:`Sessions.get`.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING
from urllib.parse import quote

from dodomain._transport import RequestSpec
from dodomain._validation import validate_create_keyless_session, validate_create_session
from dodomain.errors import InvalidRequestError
from dodomain.keyless import AbortEvent
from dodomain.models import (
    ConnectSessionSummary,
    DetectResult,
    DnsRecord,
    IntegratorSession,
    PublicSession,
    VerifyResult,
)
from dodomain.resources.keyless import async_create_keyless_session, create_keyless_session

if TYPE_CHECKING:  # pragma: no cover
    from dodomain._client import AsyncDoDomain, DoDomain

__all__ = ["AsyncSessions", "Sessions"]

#: The literal prefix every session token is minted with (``SESSION_TOKEN_PREFIX``
#: in the app repo). Session ids are cuids — ``c`` + base36, never an underscore —
#: so the two key spaces cannot collide, which is exactly why the server can serve
#: both arms off one path.
SESSION_TOKEN_PREFIX = "dd_sess_"


def _token_path(token: str, suffix: str = "") -> str:
    if not isinstance(token, str) or not token.strip():
        raise ValueError("a session token is required")
    return f"/api/v1/sessions/{quote(token, safe='')}{suffix}"


def _session_id_path(session_id: str) -> str:
    """The authed arm's path, refusing a token before it can silently succeed.

    Passing a token here would *work* — the server would take the token arm and
    answer the public shape — and then fail deep inside the parser with a missing
    ``appId``. Refusing it up front says the useful thing instead.
    """
    if not isinstance(session_id, str) or not session_id.strip():
        raise InvalidRequestError(
            "invalid_request", status_code=0, message="a session id is required."
        )
    if session_id.startswith(SESSION_TOKEN_PREFIX):
        raise InvalidRequestError(
            "invalid_request",
            status_code=0,
            message=(
                f"that is a session TOKEN ({SESSION_TOKEN_PREFIX}…), not a session id. "
                "Use sessions.retrieve(token) for the token-public shape, or pass the "
                "`sessionId` your webhook carried."
            ),
        )
    return f"/api/v1/sessions/{quote(session_id, safe='')}"


def _keyless_body(
    *,
    domain: str,
    records: Sequence[DnsRecord] | Iterable[DnsRecord],
    app_id: str | None,
    app_name: str | None,
    recipe: str | None,
    return_url: str | None,
    locale: str | None,
    customer_ref: str | None,
) -> dict[str, object]:
    return validate_create_keyless_session(
        domain=domain,
        records=records,
        app_id=app_id,
        app_name=app_name,
        recipe=recipe,
        return_url=return_url,
        locale=locale,
        customer_ref=customer_ref,
    )


def _spec_create(
    *,
    domain: str,
    records: Sequence[DnsRecord] | Iterable[DnsRecord],
    app_id: str | None,
    app_name: str | None,
    recipe: str | None,
    return_url: str | None,
    locale: str | None,
    customer_ref: str | None,
    is_oauth: bool,
    idempotency_key: str | None,
) -> RequestSpec:
    if app_name is not None:
        raise InvalidRequestError(
            "invalid_request",
            status_code=0,
            message="app_name names a keyless app; a secret-key client's app already has its name.",
        )
    body = validate_create_session(
        domain=domain,
        records=records,
        app_id=app_id,
        recipe=recipe,
        return_url=return_url,
        locale=locale,
        customer_ref=customer_ref,
        is_oauth=is_oauth,
    )
    return RequestSpec("POST", "/api/v1/sessions", json_body=body, idempotency_key=idempotency_key)


class Sessions:
    """``client.sessions``"""

    def __init__(self, client: DoDomain) -> None:
        self._client = client

    def create(
        self,
        *,
        domain: str,
        records: Sequence[DnsRecord] | Iterable[DnsRecord],
        app_id: str | None = None,
        recipe: str | None = None,
        return_url: str | None = None,
        locale: str | None = None,
        customer_ref: str | None = None,
        idempotency_key: str | None = None,
        app_name: str | None = None,
        abort: AbortEvent | None = None,
    ) -> ConnectSessionSummary:
        """Mint a connect session and get the URL to send the customer to.

        On a keyless client (``DoDomain(keyless=True)``) this calls
        ``POST /api/v1/keyless/sessions`` instead: the first call solves the proof
        of work the API asks for (about 1 to 3 seconds at the usual 20 bits) and
        retries with it, then the client keeps the returned ``dd_ks_`` key
        (:attr:`~dodomain.DoDomain.keyless_key`) and later calls need no proof.
        The result then carries ``keyless``: the allowance and the ``claim_url``
        that moves the app into an account. A keyless refusal raises
        :class:`~dodomain.errors.DoDomainKeylessError` (branch on ``code``).

        Args:
            domain: The hostname being connected, e.g. ``app.customer.com``. No
                scheme, port or trailing dot; at least two labels.
            records: The DNS records the customer must end up with. At least one.
                An ``MX`` record must carry a ``priority``; an ``SRV`` record
                ``priority``, ``weight`` and ``port``; a ``CAA`` record ``flags``
                and ``tag``. ``NS`` is accepted below the zone apex only.
            app_id: Which of your apps owns the session. **Required** when
                authenticating with an OAuth access token (team-scoped); omit it
                with a ``dd_sk_`` key, whose app is implicit.
            recipe: Accepted and stored for wire compatibility; consumed by
                nothing today.
            return_url: Where the hosted flow offers to send the customer back.
                ``http``/``https`` only, no embedded credentials, ≤2048 chars.
            locale: The language the hosted connect page speaks to the customer,
                a BCP 47 tag such as ``"fr"``, ``"fr-CA"`` or ``"pt-BR"`` (35
                characters max). The page speaks English, French, Spanish,
                German and Brazilian Portuguese; the tag outranks the customer's
                browser language, and the customer can still pick another in the
                page. An unknown tag is stored as English, never refused. Omit
                it to follow the browser. The stored language comes back as
                :attr:`~dodomain.models.ConnectSessionSummary.locale`.
            customer_ref: Your own id for the customer this session is for
                (``"cus_123"``): 1 to 64 letters, digits and ``_ . : -``,
                starting with a letter or digit. Sent as ``customerRef``, echoed
                as ``data["customerRef"]`` in every webhook about the session and
                used to group the dashboard's Customers page. An id, never
                personal data: no email addresses or names (the pattern refuses
                ``@`` and spaces).
            idempotency_key: Forwarded as ``Idempotency-Key``. **The API does not
                currently honour it**, and this call is *not* idempotent — every
                call mints a new session, token and quota unit.
            app_name: Keyless only: the name DoDomain's hosted connect page shows
                for the test app (the first call only; trimmed, 1 to 60
                characters). A secret-key client refuses it.
            abort: Keyless only: a :class:`threading.Event` (anything with
                ``is_set()``). Setting it stops the proof-of-work search, and the
                wait for another thread's keyless start, with
                ``KEYLESS_PROOF_ABORTED``. A request already in flight finishes,
                bounded by the client's ``timeout``.

        Returns:
            The new :class:`~dodomain.models.ConnectSessionSummary`.

        Raises:
            InvalidRequestError: Locally, before any HTTP request, when the input
                cannot satisfy the API's schema.
            QuotaExceededError: The free plan's monthly connection cap is spent.
            DoDomainKeylessError: Keyless mode: a ``KEYLESS_*`` refusal, or a
                proof that timed out, was aborted or cannot be solved.
        """
        if self._client.is_keyless:
            body = _keyless_body(
                domain=domain,
                records=records,
                app_id=app_id,
                app_name=app_name,
                recipe=recipe,
                return_url=return_url,
                locale=locale,
                customer_ref=customer_ref,
            )
            return create_keyless_session(
                self._client, body, abort=abort, idempotency_key=idempotency_key
            )
        spec = _spec_create(
            domain=domain,
            records=records,
            app_id=app_id,
            app_name=app_name,
            recipe=recipe,
            return_url=return_url,
            locale=locale,
            customer_ref=customer_ref,
            is_oauth=self._client.is_oauth,
            idempotency_key=idempotency_key,
        )
        return ConnectSessionSummary._from_api(
            self._client.request(spec), base_url=self._client.base_url
        )

    def get(self, session_id: str) -> IntegratorSession:
        """Read a session back **by id**, with your credential.

        This is the arm to use from your server, and the only one that answers two
        questions :meth:`retrieve` cannot:

        * Webhooks carry ``sessionId``, never the token, so this is how a
          ``session.abandoned`` / ``session.completed`` receiver asks what state the
          session ended in without having stored the token at creation.
        * It reads an **expired** session. :meth:`retrieve` raises
          :class:`~dodomain.errors.ExpiredError` forever once the 24h TTL passes,
          which is right for a capability URL and useless for support.

        The returned :class:`~dodomain.models.IntegratorSession` is a different
        shape from :meth:`retrieve`'s — its ``records`` are composed names with
        **no ``value``**, and it adds ``app_id``, ``connection_id`` and ``expired``.

        Raises:
            InvalidRequestError: Locally, if handed a ``dd_sess_`` token instead of
                an id.
            NotFoundError: Unknown id — or one you do not own.
        """
        return IntegratorSession._from_api(
            self._client.request(RequestSpec("GET", _session_id_path(session_id)))
        )

    def retrieve(self, token: str) -> PublicSession:
        """Read a session back through the token-public route.

        No ``Authorization`` header is sent: the token is the capability. Reading by
        id with your own credential is :meth:`get`.

        Raises:
            NotFoundError: No such token.
            ExpiredError: The session's 24h TTL has elapsed.
            AuthenticationError: If ``token`` is not ``dd_sess_``-shaped. One server
                path serves both arms and picks between them *structurally* off that
                prefix, so a malformed value is routed to the authed arm — which this
                method sends no credential to. A garbled token therefore answers
                **401, not 404**; verified against production, and surprising enough
                to be worth knowing before you debug it as an auth problem.
        """
        return PublicSession._from_api(
            self._client.request(RequestSpec("GET", _token_path(token), auth=False))
        )

    def detect(self, token: str) -> DetectResult:
        """Detect the domain's DNS provider and the connect path it will take.

        Token-public. Persists the detected tier on the session.
        """
        return DetectResult._from_api(
            self._client.request(RequestSpec("POST", _token_path(token, "/detect"), auth=False))
        )

    def verify(self, token: str) -> VerifyResult:
        """Check the session's records against live DNS.

        Token-public, and idempotent by construction server-side: the atomic
        claim inside ``finalizeConnection`` makes a double-verify a no-op — no
        double metering, no duplicate webhook — so retrying it yourself is safe.
        """
        return VerifyResult._from_api(
            self._client.request(RequestSpec("POST", _token_path(token, "/verify"), auth=False))
        )


class AsyncSessions:
    """``client.sessions`` on :class:`~dodomain.AsyncDoDomain`."""

    def __init__(self, client: AsyncDoDomain) -> None:
        self._client = client

    async def create(
        self,
        *,
        domain: str,
        records: Sequence[DnsRecord] | Iterable[DnsRecord],
        app_id: str | None = None,
        recipe: str | None = None,
        return_url: str | None = None,
        locale: str | None = None,
        customer_ref: str | None = None,
        idempotency_key: str | None = None,
        app_name: str | None = None,
        abort: AbortEvent | None = None,
    ) -> ConnectSessionSummary:
        """Mint a connect session. See :meth:`Sessions.create`.

        Keyless mode: ``abort`` takes an :class:`asyncio.Event` (or anything with
        ``is_set()``), and cancelling the task stops the request and the
        proof-of-work search alike.
        """
        if self._client.is_keyless:
            body = _keyless_body(
                domain=domain,
                records=records,
                app_id=app_id,
                app_name=app_name,
                recipe=recipe,
                return_url=return_url,
                locale=locale,
                customer_ref=customer_ref,
            )
            return await async_create_keyless_session(
                self._client, body, abort=abort, idempotency_key=idempotency_key
            )
        spec = _spec_create(
            domain=domain,
            records=records,
            app_id=app_id,
            app_name=app_name,
            recipe=recipe,
            return_url=return_url,
            locale=locale,
            customer_ref=customer_ref,
            is_oauth=self._client.is_oauth,
            idempotency_key=idempotency_key,
        )
        return ConnectSessionSummary._from_api(
            await self._client.request(spec), base_url=self._client.base_url
        )

    async def get(self, session_id: str) -> IntegratorSession:
        """Read a session back by id, authed. See :meth:`Sessions.get`."""
        return IntegratorSession._from_api(
            await self._client.request(RequestSpec("GET", _session_id_path(session_id)))
        )

    async def retrieve(self, token: str) -> PublicSession:
        """Read a session back. See :meth:`Sessions.retrieve`."""
        return PublicSession._from_api(
            await self._client.request(RequestSpec("GET", _token_path(token), auth=False))
        )

    async def detect(self, token: str) -> DetectResult:
        """Detect the DNS provider. See :meth:`Sessions.detect`."""
        return DetectResult._from_api(
            await self._client.request(
                RequestSpec("POST", _token_path(token, "/detect"), auth=False)
            )
        )

    async def verify(self, token: str) -> VerifyResult:
        """Check records against live DNS. See :meth:`Sessions.verify`."""
        return VerifyResult._from_api(
            await self._client.request(
                RequestSpec("POST", _token_path(token, "/verify"), auth=False)
            )
        )
