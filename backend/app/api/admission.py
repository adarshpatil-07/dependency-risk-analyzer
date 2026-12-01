from __future__ import annotations

import asyncio
import json
import math
import time
from collections import OrderedDict, deque

from starlette.types import ASGIApp, Message, Receive, Scope, Send

_RATE_WINDOW_SECONDS = 60.0
_MAX_TRACKED_BUCKETS = 4096


class AnalysisAdmissionMiddleware:
    """Bound analysis request bodies and apply per-client in-process limits."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        max_body_bytes: int,
        analysis_creations_per_minute: int,
        api_requests_per_minute: int,
        api_prefix: str = "/api/v1",
        max_concurrent_body_reads: int = 2,
    ) -> None:
        if min(
            max_body_bytes,
            analysis_creations_per_minute,
            api_requests_per_minute,
            max_concurrent_body_reads,
        ) < 1:
            raise ValueError("Admission limits must be positive.")
        self.app = app
        self.max_body_bytes = max_body_bytes
        self.analysis_creations_per_minute = analysis_creations_per_minute
        self.api_requests_per_minute = api_requests_per_minute
        self.api_prefix = api_prefix.rstrip("/")
        self.analysis_path = f"{self.api_prefix}/analyses"
        self._body_slots = asyncio.Semaphore(max_concurrent_body_reads)
        self._buckets: OrderedDict[
            tuple[str, str],
            deque[float],
        ] = OrderedDict()
        self._lock = asyncio.Lock()

    async def __call__(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
    ) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        if (
            path != self.api_prefix
            and not path.startswith(f"{self.api_prefix}/")
        ) or scope.get("method") == "OPTIONS":
            await self.app(scope, receive, send)
            return

        is_creation = (
            scope.get("method") == "POST"
            and path.rstrip("/") == self.analysis_path
        )
        client = scope.get("client")
        client_host = (
            str(client[0])
            if isinstance(client, (tuple, list)) and client
            else "unknown"
        )
        category = "analysis" if is_creation else "api"
        limit = (
            self.analysis_creations_per_minute
            if is_creation
            else self.api_requests_per_minute
        )
        allowed, retry_after = await self._acquire(client_host, category, limit)
        if not allowed:
            await _send_error(
                send,
                status_code=429,
                code="rate_limited",
                message="The request rate limit was exceeded.",
                headers={"Retry-After": str(retry_after or 1)},
            )
            return

        if is_creation:
            content_length = _content_length(scope)
            if (
                content_length is not None
                and content_length > self.max_body_bytes
            ):
                await _send_error(
                    send,
                    status_code=413,
                    code="payload_too_large",
                    message="The analysis request body exceeds the allowed size.",
                )
                return
            await self._body_slots.acquire()
            body_slot_held = True

            def release_body_slot() -> None:
                nonlocal body_slot_held
                if body_slot_held:
                    self._body_slots.release()
                    body_slot_held = False

            try:
                body = bytearray()
                body_size = 0
                while True:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        return
                    chunk = message.get("body", b"")
                    if body_size + len(chunk) > self.max_body_bytes:
                        await _send_error(
                            send,
                            status_code=413,
                            code="payload_too_large",
                            message=(
                                "The analysis request body exceeds the "
                                "allowed size."
                            ),
                        )
                        return
                    if chunk:
                        body.extend(chunk)
                    body_size += len(chunk)
                    if not message.get("more_body", False):
                        break

                body_bytes = bytes(body)
                del body
                body_replayed = False

                async def replay_body() -> Message:
                    nonlocal body_bytes, body_replayed
                    if not body_replayed:
                        body_replayed = True
                        message_body = body_bytes
                        body_bytes = b""
                        return {
                            "type": "http.request",
                            "body": message_body,
                            "more_body": False,
                        }
                    return {
                        "type": "http.request",
                        "body": b"",
                        "more_body": False,
                    }

                async def guarded_send(message: Message) -> None:
                    if (
                        message["type"] == "http.response.body"
                        and not message.get("more_body", False)
                    ):
                        release_body_slot()
                    await send(message)

                await self.app(scope, replay_body, guarded_send)
            finally:
                release_body_slot()
            return

        await self.app(scope, receive, send)

    async def _acquire(
        self,
        client: str,
        category: str,
        limit: int,
    ) -> tuple[bool, int | None]:
        now = time.monotonic()
        key = (client, category)
        async with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                while len(self._buckets) >= _MAX_TRACKED_BUCKETS:
                    oldest_key = next(iter(self._buckets))
                    oldest_bucket = self._buckets[oldest_key]
                    while (
                        oldest_bucket
                        and oldest_bucket[0] <= now - _RATE_WINDOW_SECONDS
                    ):
                        oldest_bucket.popleft()
                    if not oldest_bucket:
                        self._buckets.pop(oldest_key)
                        continue
                    retry_after = math.ceil(
                        oldest_bucket[0] + _RATE_WINDOW_SECONDS - now,
                    )
                    return False, max(1, retry_after)
                bucket = deque()
                self._buckets[key] = bucket
            while bucket and bucket[0] <= now - _RATE_WINDOW_SECONDS:
                bucket.popleft()
            self._buckets.move_to_end(key)
            if len(bucket) >= limit:
                retry_after = math.ceil(
                    bucket[0] + _RATE_WINDOW_SECONDS - now,
                )
                return False, max(1, retry_after)
            bucket.append(now)
            return True, None


def _content_length(scope: Scope) -> int | None:
    for key, value in scope.get("headers", ()):
        if key.lower() == b"content-length":
            try:
                length = int(value)
            except (TypeError, ValueError):
                return None
            return max(0, length)
    return None


async def _send_error(
    send: Send,
    *,
    status_code: int,
    code: str,
    message: str,
    headers: dict[str, str] | None = None,
) -> None:
    body = json.dumps(
        {"error": {"code": code, "message": message, "details": None}},
        separators=(",", ":"),
    ).encode("utf-8")
    response_headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    response_headers.extend(
        (key.lower().encode("latin-1"), value.encode("latin-1"))
        for key, value in (headers or {}).items()
    )
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": response_headers,
        },
    )
    await send({"type": "http.response.body", "body": body})
