"""FastAPI demo service exposing mask/unmask plus the admin switch.

Run as a factory so importing the module never requires GW_MASK_KEY::

    uvicorn gw_masking.api.app:create_app --factory --port 8099

Integration points (stubs kept explicit until the other work items land):
* the admin identity arrives as actor_id/actor_role in the toggle request
  (role stub for the gateway auth service);
* the provider call goes to FakeProviderTransport instead of a vendor SDK.
"""
from __future__ import annotations

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from ..config import PLACEHOLDER_NOTICE, Settings
from ..errors import (
    AuditWriteError,
    InvalidRequestError,
    MappingAuthError,
    MappingBusyError,
    MappingFormatError,
    MappingNotFound,
    MaskingError,
    OutboundLeakError,
    PermissionDeniedError,
    PlaceholderMismatchError,
)
from ..gateway import ModelGateway
from ..logging_redaction import install_logging
from ..service import MaskingService, build_service
from .schemas import (
    ConfigResponse,
    MaskRequest,
    MaskResponse,
    RelayRequest,
    RelayResponse,
    ToggleRequest,
    ToggleResponse,
    UnmaskRequest,
    UnmaskResponse,
)

ERROR_STATUS: tuple[tuple[type[MaskingError], int], ...] = (
    (MappingNotFound, 404),
    (MappingAuthError, 400),
    (MappingFormatError, 400),
    (MappingBusyError, 409),
    (PlaceholderMismatchError, 409),
    (PermissionDeniedError, 403),
    (OutboundLeakError, 502),
    (AuditWriteError, 503),
    (InvalidRequestError, 422),
)


def _status_for(exc: MaskingError) -> int:
    for error_type, status in ERROR_STATUS:
        if isinstance(exc, error_type):
            return status
    return 500


def create_app(service: MaskingService | None = None, settings: Settings | None = None) -> FastAPI:
    if service is None:
        settings = settings or Settings.from_env()
        install_logging(settings.log_level)
        service = build_service(settings)
    gateway = ModelGateway(service)

    app = FastAPI(
        title="GW Masking Service",
        version="1.0.0",
        description="调用前脱敏：占位符替换与请求级 AES-GCM 加密映射表",
    )
    app.state.service = service
    app.state.gateway = gateway

    @app.exception_handler(MaskingError)
    async def masking_error_handler(request: Request, exc: MaskingError) -> JSONResponse:
        del request
        return JSONResponse(
            status_code=_status_for(exc),
            content={"error": {"code": exc.code, "message": exc.message}},
        )

    @app.get("/")
    def index() -> dict:
        return {
            "service": "gw-masking",
            "version": "1.0.0",
            "endpoints": [
                "POST /api/gw/mask",
                "POST /api/gw/unmask",
                "POST /api/gw/mask-and-send",
                "GET /api/gw/config",
                "POST /api/gw/config/mask",
                "GET /healthz",
            ],
        }

    @app.get("/healthz")
    def healthz(request: Request) -> dict:
        svc: MaskingService = request.app.state.service
        return {"status": "ok", "mask_enabled": svc.is_mask_enabled()}

    @app.get("/api/gw/config", response_model=ConfigResponse)
    def get_config(request: Request) -> ConfigResponse:
        svc: MaskingService = request.app.state.service
        return ConfigResponse(
            mask_enabled=svc.is_mask_enabled(),
            ttl_seconds=svc.ttl_seconds,
            placeholder_notice=PLACEHOLDER_NOTICE,
        )

    @app.post("/api/gw/mask", response_model=MaskResponse)
    def mask(payload: MaskRequest, response: Response, request: Request) -> MaskResponse:
        svc: MaskingService = request.app.state.service
        result = svc.mask(
            [message.model_dump() for message in payload.messages],
            payload.request_id,
        )
        for name, value in result.headers().items():
            response.headers[name] = value
        return MaskResponse(**result.as_dict())

    @app.post("/api/gw/unmask", response_model=UnmaskResponse)
    def unmask(payload: UnmaskRequest, request: Request) -> UnmaskResponse:
        svc: MaskingService = request.app.state.service
        result = svc.restore(payload.masked_text, payload.request_id)
        return UnmaskResponse(
            request_id=result.request_id,
            text=result.text,
            restored_count=result.restored_count,
        )

    @app.post("/api/gw/mask-and-send", response_model=RelayResponse)
    def mask_and_send(payload: RelayRequest, response: Response, request: Request) -> RelayResponse:
        gateway: ModelGateway = request.app.state.gateway
        result = gateway.complete(
            [message.model_dump() for message in payload.messages],
            payload.request_id,
        )
        for name, value in result.headers().items():
            response.headers[name] = value
        return RelayResponse(
            request_id=result.request_id,
            masked_entity_count=result.masked_entity_count,
            distinct_entity_count=result.distinct_entity_count,
            messages=result.masked_messages,
            provider_payload=result.provider_payload,
            provider_response=result.provider_response,
        )

    @app.post("/api/gw/config/mask", response_model=ToggleResponse)
    def toggle_mask(payload: ToggleRequest, request: Request) -> ToggleResponse:
        from ..audit import AdminActor

        svc: MaskingService = request.app.state.service
        actor = AdminActor(
            actor_id=payload.actor_id,
            roles=frozenset({payload.actor_role}),
        )
        enabled = svc.set_mask_enabled(payload.enabled, actor, payload.reason)
        return ToggleResponse(
            mask_enabled=enabled,
            actor_id=payload.actor_id,
            reason=payload.reason,
        )

    return app
