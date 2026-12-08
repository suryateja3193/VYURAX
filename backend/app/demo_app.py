"""Dedicated localhost demonstration application."""

import os
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from starlette.middleware.trustedhost import (
    TrustedHostMiddleware,
)

from backend.app.demo_runtime import (
    create_demonstration_runtime,
)

from backend.app.api.demonstration import (
    DemonstrationController,
    install_demonstration_api,
)


ALLOWED_ORIGINS = frozenset({
    "http://127.0.0.1:8001",
    "http://localhost:8001",
})


def create_demo_app():
    """Create a fresh, explicitly isolated demonstration session."""

    demonstration = create_demonstration_runtime()
    controller = DemonstrationController(demonstration)

    # Save only the independently generated demonstration key.
    # The permanent monitoring credential is never reused.

    key_path = (
        demonstration.session_root
        / "demonstration-api-key"
    )

    fd = os.open(
        key_path,
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | os.O_NOFOLLOW,
        0o600,
    )

    with os.fdopen(fd, "w", encoding="utf-8") as output:
        output.write(demonstration.monitoring_key + "\n")
        output.flush()
        os.fsync(output.fileno())

    frontend = (
        Path(__file__).resolve().parents[2]
        / "frontend/demo.html"
    )

    if not frontend.is_file() or frontend.is_symlink():
        raise RuntimeError(
            "Demonstration frontend unavailable."
        )

    app = FastAPI(
        title="VYURAX Synthetic Laboratory",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    app.state.demonstration_controller = controller

    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=["127.0.0.1", "localhost"],
    )

    @app.middleware("http")
    async def enforce_boundary(request: Request, call_next):
        host = request.client.host if request.client else None

        if host not in {"127.0.0.1", "::1"}:
            response = JSONResponse(
                {"detail": "Local access only."},
                status_code=403,
            )

        elif (
            len(request.headers.getlist("origin")) > 1
            or (
                request.headers.get("origin") is not None
                and request.headers.get("origin")
                    not in ALLOWED_ORIGINS
            )
        ):
            response = JSONResponse(
                {"detail": "Untrusted request origin."},
                status_code=403,
            )

        elif (
            request.method == "POST"
            and request.headers.get("content-type", "")
                .split(";", 1)[0].strip().lower()
                != "application/json"
        ):
            response = JSONResponse(
                {"detail": "JSON request required."},
                status_code=415,
            )

        else:
            response = await call_next(request)

        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"

        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; "
            "script-src 'self'; "
            "style-src 'unsafe-inline'; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'none'; "
            "form-action 'none'"
        )

        return response

    @app.get("/")
    @app.get("/demo")
    def dashboard():
        return FileResponse(
            frontend,
            media_type="text/html",
        )

    @app.get("/demo.js")
    def dashboard_script():
        return FileResponse(
            frontend.with_name("demo.js"),
            media_type="application/javascript",
        )

    install_demonstration_api(app, controller)

    return app


def main():
    """Supported single-worker, loopback-only server launcher."""

    import uvicorn

    app = create_demo_app()

    controller = app.state.demonstration_controller

    print(
        "Demonstration key file:",
        controller.demonstration.session_root
        / "demonstration-api-key",
        flush=True,
    )

    print(
        "Classification: SYNTHETIC_LABORATORY",
        flush=True,
    )

    uvicorn.run(
        app,
        host="127.0.0.1",
        port=8001,
        workers=1,
        proxy_headers=False,
        access_log=False,
    )


if __name__ == "__main__":
    main()
