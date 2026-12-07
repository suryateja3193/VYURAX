"""VYURAX FastAPI application factory."""

import os
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

from backend.app.api.monitoring import router as monitoring_router
from backend.app.core.monitoring_service import MonitoringService


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DASHBOARD_FILE = PROJECT_ROOT / "frontend" / "index.html"


def create_app(
    monitoring_service: MonitoringService | None = None,
    monitoring_api_key: str | None = None,
    lifespan=None,
) -> FastAPI:
    """
    Create the VYURAX HTTP application.

    Runtime dependencies must be constructed and supplied explicitly.
    The monitoring API key may be supplied directly or through the
    VYURAX_MONITORING_API_KEY environment variable.

    This factory does not create security engines, databases, or components.
    """

    if (
        monitoring_service is not None
        and not isinstance(monitoring_service, MonitoringService)
    ):
        raise TypeError(
            "monitoring_service must be a MonitoringService instance."
        )

    if monitoring_api_key is not None and (
        not isinstance(monitoring_api_key, str)
        or not monitoring_api_key
    ):
        raise ValueError(
            "monitoring_api_key must be a non-empty string when supplied."
        )

    configured_api_key = (
        monitoring_api_key
        if monitoring_api_key is not None
        else os.environ.get("VYURAX_MONITORING_API_KEY") or None
    )

    application = FastAPI(
        title="VYURAX Monitoring API",
        description=(
            "Read-only operational monitoring for the VYURAX "
            "adaptive cybersecurity architecture."
        ),
        version="0.3.0",
        lifespan=lifespan,
    )

    application.state.monitoring_service = monitoring_service
    application.state.monitoring_api_key = configured_api_key

    application.include_router(monitoring_router)

    @application.get("/", include_in_schema=False)
    def dashboard():
        """Serve the VYURAX monitoring dashboard."""

        if not DASHBOARD_FILE.is_file():
            raise HTTPException(
                status_code=404,
                detail="VYURAX dashboard file was not found.",
            )

        return FileResponse(
            path=DASHBOARD_FILE,
            media_type="text/html",
        )

    return application


# Allows the application to be started with:
# uvicorn backend.app.main:app
#
# Monitoring endpoints return HTTP 503 until both a real MonitoringService
# and VYURAX_MONITORING_API_KEY are explicitly configured.
app = create_app()
