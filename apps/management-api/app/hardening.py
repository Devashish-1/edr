from starlette.datastructures import Headers, MutableHeaders
from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

# Heartbeats can include several hundred bounded inventory records.
MAX_REQUEST_BYTES = 512 * 1024


class ApiHardening:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        is_api = scope["path"].startswith("/api/")

        async def protected_send(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["X-Content-Type-Options"] = "nosniff"
                headers["X-Frame-Options"] = "DENY"
                headers["Referrer-Policy"] = "no-referrer"
                if is_api:
                    headers["Cache-Control"] = "no-store"
            await send(message)

        if not is_api:
            await self.app(scope, receive, protected_send)
            return

        length = Headers(scope=scope).get("content-length")
        if length is not None:
            if not length.isascii() or not length.isdecimal():
                await JSONResponse({"detail": "Invalid content length"}, status_code=400)(
                    scope, receive, protected_send
                )
                return
            # Compare decimal strings so even an abnormally long header never reaches int().
            size = length.lstrip("0") or "0"
            maximum = str(MAX_REQUEST_BYTES)
            if (len(size), size) > (len(maximum), maximum):
                await JSONResponse({"detail": "Request body too large"}, status_code=413)(
                    scope, receive, protected_send
                )
                return

        received = 0

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > MAX_REQUEST_BYTES:
                    raise HTTPException(413, "Request body too large")
            return message

        await self.app(scope, limited_receive, protected_send)
