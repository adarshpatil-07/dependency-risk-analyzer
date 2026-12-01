from __future__ import annotations

import asyncio
import json
import math
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

import httpx

from app.core.config import settings
from app.osv.models import OsvPackageIdentity

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
_RETRYABLE_STATUSES = {429, 500, 502, 503, 504}
_MAX_RETRY_AFTER_SECONDS = 30.0


class OsvClientError(Exception):
    """Sanitized upstream failure, including records from completed pages."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class OsvClient:
    """Reusable async client for exact-version queries to the official OSV API."""

    def __init__(
        self,
        *,
        http_client: httpx.AsyncClient | None = None,
        connect_timeout_s: float = settings.osv_connect_timeout_s,
        read_timeout_s: float = settings.osv_read_timeout_s,
        max_retries: int = settings.osv_max_retries,
        max_response_bytes: int = settings.osv_max_response_bytes,
        max_total_response_bytes: int = settings.max_analysis_result_bytes,
        max_pages: int = settings.osv_max_pages,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        if connect_timeout_s <= 0 or read_timeout_s <= 0:
            raise ValueError("OSV timeouts must be positive.")
        if (
            max_retries < 0
            or max_response_bytes < 1
            or max_total_response_bytes < 1
            or max_pages < 1
        ):
            raise ValueError("OSV retry, response, and page limits are invalid.")

        self._http_client = http_client or httpx.AsyncClient(
            timeout=httpx.Timeout(
                timeout=read_timeout_s,
                connect=connect_timeout_s,
            ),
            follow_redirects=False,
            headers={
                "Accept": "application/json",
                "User-Agent": f"dependency-risk-analyzer/{settings.app_version}",
            },
        )
        self._owns_http_client = http_client is None
        self._max_retries = max_retries
        self._max_response_bytes = max_response_bytes
        self._response_budget = _ResponseByteBudget(max_total_response_bytes)
        self._max_pages = max_pages
        self._sleep = sleep

    async def __aenter__(self) -> OsvClient:
        return self

    async def __aexit__(self, *_: object) -> None:
        if self._owns_http_client:
            await self._http_client.aclose()

    async def query_pages(
        self,
        identity: OsvPackageIdentity,
    ) -> AsyncIterator[tuple[Any, ...]]:
        """Yield one bounded page at a time while following OSV pagination."""
        seen_tokens: set[str] = set()
        page_token: str | None = None

        for _ in range(self._max_pages):
            payload: dict[str, Any] = {
                "package": {
                    "ecosystem": identity.ecosystem,
                    "name": identity.package_name,
                },
                "version": identity.version,
            }
            if page_token is not None:
                payload["page_token"] = page_token

            response_data = await self._request_page(payload)
            if set(response_data) - {"vulns", "next_page_token"}:
                raise OsvClientError("unexpected_response")
            page_vulnerabilities = response_data.get("vulns", [])
            if not isinstance(page_vulnerabilities, list):
                raise OsvClientError("unexpected_response")
            next_token = response_data.get("next_page_token")
            yield tuple(page_vulnerabilities)
            if next_token is None or next_token == "":
                return
            if not isinstance(next_token, str) or next_token in seen_tokens:
                raise OsvClientError("unexpected_response")
            seen_tokens.add(next_token)
            page_token = next_token

        raise OsvClientError("page_limit_exceeded")

    async def _request_page(
        self,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        for attempt in range(self._max_retries + 1):
            try:
                async with self._http_client.stream(
                    "POST",
                    OSV_QUERY_URL,
                    json=payload,
                ) as response:
                    status_code = response.status_code
                    if status_code in _RETRYABLE_STATUSES:
                        if attempt < self._max_retries:
                            retry_after = _retry_after_seconds(
                                response.headers.get("Retry-After")
                            )
                            delay = (
                                retry_after
                                if retry_after is not None
                                else 0.1 * (2**attempt)
                            )
                        else:
                            raise OsvClientError(f"http_{status_code}")
                    elif status_code >= 300:
                        raise OsvClientError(f"http_{status_code}")
                    else:
                        raw_body = await _read_limited_body(
                            response,
                            self._max_response_bytes,
                            reserve=self._response_budget.reserve,
                        )
                        try:
                            decoded = json.loads(raw_body)
                        except (
                            RecursionError,
                            UnicodeDecodeError,
                            json.JSONDecodeError,
                        ) as exc:
                            raise OsvClientError("invalid_json") from exc
                        if not isinstance(decoded, dict):
                            raise OsvClientError("unexpected_response")
                        return decoded
            except OsvClientError:
                raise
            except httpx.DecodingError as exc:
                raise OsvClientError("invalid_response_encoding") from exc
            except httpx.TimeoutException as exc:
                if attempt >= self._max_retries:
                    raise OsvClientError("timeout") from exc
                delay = 0.1 * (2**attempt)
            except httpx.RequestError as exc:
                if attempt >= self._max_retries:
                    raise OsvClientError("connection_error") from exc
                delay = 0.1 * (2**attempt)

            await self._sleep(delay)

        raise OsvClientError("request_failed")


async def _read_limited_body(
    response: httpx.Response,
    maximum_bytes: int,
    *,
    reserve: Callable[[int], Awaitable[bool]] | None = None,
) -> bytes:
    content_length = response.headers.get("Content-Length")
    if content_length is not None:
        try:
            if int(content_length) > maximum_bytes:
                raise OsvClientError("response_too_large")
        except ValueError:
            pass

    body = bytearray()
    async for chunk in response.aiter_bytes():
        if len(body) + len(chunk) > maximum_bytes:
            raise OsvClientError("response_too_large")
        if reserve is not None and not await reserve(len(chunk)):
            raise OsvClientError("response_too_large")
        body.extend(chunk)
    return bytes(body)


class _ResponseByteBudget:
    def __init__(self, maximum_bytes: int) -> None:
        self._maximum_bytes = maximum_bytes
        self._used_bytes = 0
        self._lock = asyncio.Lock()

    async def reserve(self, size: int) -> bool:
        async with self._lock:
            if self._used_bytes + size > self._maximum_bytes:
                return False
            self._used_bytes += size
            return True


def _retry_after_seconds(value: str | None) -> float | None:
    if value is None:
        return None
    try:
        seconds = float(value)
    except ValueError:
        try:
            retry_at = parsedate_to_datetime(value)
            if retry_at.tzinfo is None:
                retry_at = retry_at.replace(tzinfo=UTC)
            seconds = (retry_at - datetime.now(UTC)).total_seconds()
        except (TypeError, ValueError, OverflowError):
            return None
    if not math.isfinite(seconds):
        return None
    return min(max(seconds, 0.0), _MAX_RETRY_AFTER_SECONDS)
