"""RFC 9457 Problem Details (`application/problem+json`) error handling."""

from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

PROBLEM_MEDIA_TYPE = "application/problem+json"


class ProblemError(Exception):
    def __init__(
        self,
        status: int,
        slug: str,
        title: str,
        detail: str | None = None,
        *,
        headers: dict[str, str] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(detail or title)
        self.status = status
        self.slug = slug
        self.title = title
        self.detail = detail
        self.headers = headers or {}
        self.extra = extra or {}


def _request_id(request: Request) -> str | None:
    state_id: Any = getattr(request.state, "request_id", None)
    if isinstance(state_id, str) and state_id:
        return state_id
    raw = request.headers.get("x-request-id")
    return raw.strip() if raw and raw.strip() else None


def problem_response(
    err: ProblemError,
    instance: str,
    *,
    request_id: str | None = None,
) -> JSONResponse:
    body: dict[str, Any] = {
        "type": f"https://dwms.local/problems/{err.slug}",
        "title": err.title,
        "status": err.status,
        "instance": instance,
    }
    if err.detail:
        body["detail"] = err.detail
    if request_id:
        body["request_id"] = request_id
    body.update(err.extra)
    headers = dict(err.headers)
    if request_id:
        headers.setdefault("X-Request-Id", request_id)
    return JSONResponse(
        status_code=err.status,
        content=body,
        media_type=PROBLEM_MEDIA_TYPE,
        headers=headers,
    )


def register_problem_handlers(app: FastAPI) -> None:
    @app.exception_handler(ProblemError)
    async def _handle_problem(request: Request, exc: ProblemError) -> JSONResponse:
        return problem_response(exc, request.url.path, request_id=_request_id(request))

    @app.exception_handler(RequestValidationError)
    async def _handle_validation(request: Request, exc: RequestValidationError) -> JSONResponse:
        errors = [
            {"field": ".".join(str(p) for p in e["loc"]), "message": str(e["msg"])}
            for e in exc.errors()
        ]
        err = ProblemError(
            422,
            "validation-error",
            "Validation error",
            "One or more request parameters are invalid.",
            extra={"errors": errors},
        )
        return problem_response(err, request.url.path, request_id=_request_id(request))

    @app.exception_handler(StarletteHTTPException)
    async def _handle_http(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        err = ProblemError(
            exc.status_code,
            "http-error",
            str(exc.detail),
            headers=dict(exc.headers or {}),
        )
        return problem_response(err, request.url.path, request_id=_request_id(request))
