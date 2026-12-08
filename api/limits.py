"""Bound the request work needed to start a fixture scan."""

import asyncio
from collections import deque
from math import ceil
from time import monotonic

from fastapi import HTTPException
from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

SCAN_BODY_LIMIT = 4096
SCAN_REQUESTS_PER_MINUTE = 30
SCAN_BODY_TIMEOUT_SECONDS = 5.0
_SCAN_ENDPOINTS = {"/api/scans", "/api/comparisons"}
_WINDOW_SECONDS = 60.0


class ScanRequestLimits:
    """Apply one per-worker POST budget and limit reads before JSON parsing."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        requests_per_minute: int = SCAN_REQUESTS_PER_MINUTE,
        body_timeout: float = SCAN_BODY_TIMEOUT_SECONDS,
    ) -> None:
        self.app = app
        self.requests_per_minute = requests_per_minute
        self.body_timeout = body_timeout
        self._attempts: deque[float] = deque()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if (
            scope["type"] != "http" or scope["method"] != "POST"
            or scope["path"] not in _SCAN_ENDPOINTS
        ):
            await self.app(scope, receive, send)
            return

        media_types = [
            value.partition(b";")[0].strip().lower()
            for name, value in scope["headers"] if name == b"content-type"
        ]
        if media_types != [b"application/json"]:
            response = JSONResponse(
                status_code=415, content={"detail": "Send fixture requests as application/json."},
            )
            await response(scope, receive, send)
            return

        now = monotonic()
        while self._attempts and self._attempts[0] <= now - _WINDOW_SECONDS:
            self._attempts.popleft()
        if len(self._attempts) >= self.requests_per_minute:
            retry_after = max(1, ceil(self._attempts[0] + _WINDOW_SECONDS - now))
            response = JSONResponse(
                status_code=429,
                content={"detail": "The fixture scan rate limit was reached."},
                headers={"Retry-After": str(retry_after)},
            )
            await response(scope, receive, send)
            return
        self._attempts.append(now)

        body_deadline = asyncio.get_running_loop().time() + self.body_timeout
        received = 0

        async def bounded_receive() -> Message:
            nonlocal received
            try:
                async with asyncio.timeout_at(body_deadline):
                    message = await receive()
            except TimeoutError:
                raise HTTPException(408, "The fixture request body arrived too slowly.") from None
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > SCAN_BODY_LIMIT:
                    raise HTTPException(413, "The fixture request body exceeds 4 KiB.")
            return message

        await self.app(scope, bounded_receive, send)
