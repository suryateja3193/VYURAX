"""Read-only FastAPI endpoints for VYURAX monitoring."""

import secrets

from fastapi import APIRouter, Depends, Header, HTTPException, Request

from backend.app.core.monitoring_service import MonitoringService

from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from starlette.exceptions import HTTPException as StarletteHTTPException


MONITORING_SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    "Expires": "0",
}


class MonitoringSecurityRoute(APIRoute):
    """Apply a consistent cache boundary to monitoring responses."""

    def get_route_handler(self):
        original_handler = super().get_route_handler()

        async def secure_handler(request):
            try:
                response = await original_handler(request)

            except StarletteHTTPException as exc:
                headers = dict(exc.headers or {})
                headers.update(MONITORING_SECURITY_HEADERS)

                raise StarletteHTTPException(
                    status_code=exc.status_code,
                    detail=exc.detail,
                    headers=headers,
                ) from None

            response.headers.update(MONITORING_SECURITY_HEADERS)

            return response

        return secure_handler


def require_monitoring_api_key(
    request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> None:
    """Require a configured API key before allowing monitoring access."""

    configured_key = getattr(
        request.app.state,
        "monitoring_api_key",
        None,
    )

    if not isinstance(configured_key, str) or not configured_key:
        raise HTTPException(
            status_code=503,
            detail="Monitoring API authentication is not configured.",
        )

    supplied_headers = request.headers.getlist("X-API-Key")

    if len(supplied_headers) != 1:
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing monitoring API key.",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    if not isinstance(x_api_key, str) or not secrets.compare_digest(
        x_api_key.encode("utf-8"),
        configured_key.encode("utf-8"),
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing monitoring API key.",
            headers={"WWW-Authenticate": "ApiKey"},
        )


router = APIRouter(
    prefix="/api/v1/monitoring",
    tags=["Monitoring"],
    dependencies=[Depends(require_monitoring_api_key)],
    route_class=MonitoringSecurityRoute,
)


def get_monitoring_service(request: Request) -> MonitoringService:
    """Retrieve the application-configured MonitoringService."""

    service = getattr(
        request.app.state,
        "monitoring_service",
        None,
    )

    if not isinstance(service, MonitoringService):
        raise HTTPException(
            status_code=503,
            detail="Monitoring service is not configured.",
        )

    return service


@router.get("/health")
def monitoring_health(
    service: MonitoringService = Depends(get_monitoring_service),
):
    """Return monitoring-source availability."""

    return service.get_health()


@router.get("/overview")
def monitoring_overview(
    service: MonitoringService = Depends(get_monitoring_service),
):
    """Return the consolidated monitoring overview."""

    return service.get_overview()


@router.get("/components")
def monitoring_components(
    service: MonitoringService = Depends(get_monitoring_service),
):
    """Return live and persisted component information."""

    return service.get_components()


@router.get("/formations")
def monitoring_formations(
    service: MonitoringService = Depends(get_monitoring_service),
):
    """Return primary and secondary formation state."""

    return service.get_formations()


@router.get("/aslfr")
def monitoring_aslfr(
    service: MonitoringService = Depends(get_monitoring_service),
):
    """Return ASLFR recovery journal information."""

    return service.get_aslfr()


@router.get("/cadr")
def monitoring_cadr(
    service: MonitoringService = Depends(get_monitoring_service),
):
    """Return CADR strategies and rotation history."""

    return service.get_cadr()


@router.get("/events")
def monitoring_events(
    service: MonitoringService = Depends(get_monitoring_service),
):
    """Return durable event-delivery statistics."""

    return service.get_events()


@router.get("/audit")
def monitoring_audit(
    service: MonitoringService = Depends(get_monitoring_service),
):
    """Return firewall action audit history."""

    return service.get_audit()


@router.get("/acrr")
def monitoring_acrr(
    service: MonitoringService = Depends(get_monitoring_service),
):
    """Return a read-only historical ACRR monitoring snapshot."""

    return JSONResponse(
        content=service.get_acrr(),
        headers=MONITORING_SECURITY_HEADERS,
    )


@router.get("/layer1")
def monitoring_layer1(
    service: MonitoringService = Depends(get_monitoring_service),
):
    """Return read-only Layer 1 advisory observations."""

    return JSONResponse(
        content=service.get_layer1(),
        headers=MONITORING_SECURITY_HEADERS,
    )


@router.get("/layer2")
def monitoring_layer2(
    service: MonitoringService = Depends(get_monitoring_service),
):
    """Return read-only Layer 2 advisory observations."""

    return JSONResponse(
        content=service.get_layer2(),
        headers=MONITORING_SECURITY_HEADERS,
    )

@router.get("/layer3")
def monitoring_layer3(
    service: MonitoringService = Depends(get_monitoring_service),
):
    """Return read-only Layer 3 advisory observations."""

    return JSONResponse(
        content=service.get_layer3(),
        headers=MONITORING_SECURITY_HEADERS,
    )


@router.get("/layer4")
def monitoring_layer4(
    service: MonitoringService = Depends(get_monitoring_service),
):
    """Return read-only Layer 4 advisory observations."""
    return JSONResponse(content=service.get_layer4(), headers=MONITORING_SECURITY_HEADERS)


@router.get("/layer5")
def monitoring_layer5(
    service: MonitoringService = Depends(get_monitoring_service),
):
    """Return read-only Layer 5 advisory observations."""
    return JSONResponse(content=service.get_layer5(), headers=MONITORING_SECURITY_HEADERS)


@router.get("/layer6")
def monitoring_layer6(
    service: MonitoringService = Depends(get_monitoring_service),
):
    """Return read-only Layer 6 advisory observations."""
    return JSONResponse(content=service.get_layer6(), headers=MONITORING_SECURITY_HEADERS)


@router.get("/layer7")
def monitoring_layer7(
    service: MonitoringService = Depends(get_monitoring_service),
):
    """Return read-only Layer 7 advisory observations."""
    return JSONResponse(content=service.get_layer7(), headers=MONITORING_SECURITY_HEADERS)


@router.get("/layer8")
def monitoring_layer8(
    service: MonitoringService = Depends(get_monitoring_service),
):
    """Return read-only Layer 8 advisory observations."""
    return JSONResponse(content=service.get_layer8(), headers=MONITORING_SECURITY_HEADERS)

@router.get("/ai")
def monitoring_ai():
    """Expose only authenticated, read-only offline advisory configuration status."""
    from backend.app.core.ai_monitoring import ai_monitoring_snapshot
    return JSONResponse(content=ai_monitoring_snapshot(), headers=MONITORING_SECURITY_HEADERS)
