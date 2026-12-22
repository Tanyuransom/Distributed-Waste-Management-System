"""FastAPI entry point and HTTP routes for `photo-svc` (Feature 19)."""

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import Depends, FastAPI, File, Header, Query, Request, Response, UploadFile, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from starlette.concurrency import run_in_threadpool

from app.auth import CurrentUser
from app.config import Settings, get_settings
from app.problems import ProblemError, register_problem_handlers
from app.storage import (
    ObjectStore,
    PhotoRecord,
    PhotoRepository,
    PhotoStatus,
    ReportVerifier,
    get_object_store,
    get_photo_repo,
    get_report_verifier,
)
from app.validation import ImageMimeType, build_object_key, detect_image_type, sanitize_request_id


class HealthOut(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["ok", "degraded"]
    storage: Literal["ok", "unreachable"]


class PhotoOut(BaseModel):
    model_config = ConfigDict(from_attributes=True, extra="forbid")
    photo_id: UUID
    report_id: UUID
    mime_type: ImageMimeType
    file_size: int
    uploaded_at: datetime


class PhotoListOut(BaseModel):
    model_config = ConfigDict(extra="forbid")
    items: list[PhotoOut]
    total: int


_CLOSED_REPORT_STATUSES = frozenset({"collected", "invalid"})


def _photo_not_found() -> ProblemError:
    return ProblemError(
        404,
        "not-found",
        "Photo not found",
        "No photo with this identifier exists in your district.",
    )


def _report_not_found() -> ProblemError:
    return ProblemError(
        404,
        "report-not-found",
        "Report not found",
        "No waste report with this identifier exists in your district.",
    )


def create_app() -> FastAPI:
    app = FastAPI(
        title="DWMS Photo Attachment Service API",
        version="0.2.0",
    )
    register_problem_handlers(app)

    @app.middleware("http")
    async def attach_request_id(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        req_id = sanitize_request_id(request.headers.get("x-request-id"))
        request.state.request_id = req_id
        response = await call_next(request)
        response.headers.setdefault("X-Request-Id", req_id)
        return response

    @app.get("/healthz", response_model=HealthOut, tags=["health"])
    def get_health(
        store: Annotated[ObjectStore, Depends(get_object_store)],
    ) -> JSONResponse:
        ok = store.ping()
        payload = HealthOut(
            status="ok" if ok else "degraded",
            storage="ok" if ok else "unreachable",
        )
        code = status.HTTP_200_OK if ok else status.HTTP_503_SERVICE_UNAVAILABLE
        return JSONResponse(status_code=code, content=payload.model_dump())

    @app.post(
        "/v1/api/locations/{report_id}/photos",
        response_model=PhotoOut,
        status_code=status.HTTP_201_CREATED,
        tags=["photos"],
    )
    async def upload_photo(
        report_id: UUID,
        request: Request,
        user: CurrentUser,
        response: Response,
        file: Annotated[UploadFile, File()],
        store: Annotated[ObjectStore, Depends(get_object_store)],
        repo: Annotated[PhotoRepository, Depends(get_photo_repo)],
        verifier: Annotated[ReportVerifier, Depends(get_report_verifier)],
        settings: Annotated[Settings, Depends(get_settings)],
        authorization: Annotated[str | None, Header()] = None,
    ) -> PhotoOut:
        tenant_scope = None if user.is_admin else user.tenant_id
        repo.ensure_report_access(report_id, tenant_id=tenant_scope)
        verified = await run_in_threadpool(
            verifier.verify_report,
            report_id,
            authorization=authorization,
            request_id=getattr(request.state, "request_id", None),
        )
        if verified is not None:
            if (
                not user.is_admin
                and verified.tenant_id is not None
                and verified.tenant_id != user.tenant_id
            ):
                raise _report_not_found()
            if verified.status is not None and verified.status.lower() in _CLOSED_REPORT_STATUSES:
                raise ProblemError(
                    409,
                    "report-closed",
                    "Report is closed",
                    f"Cannot attach photos to a report with status '{verified.status}'.",
                )

        report_tenant = (
            (verified.tenant_id if verified is not None else None)
            or repo.get_report_tenant(report_id)
            or user.tenant_id
        )

        data = await file.read(settings.photo_max_bytes + 1)
        mime_type, ext = detect_image_type(data, max_bytes=settings.photo_max_bytes)

        photo_id = uuid4()
        object_key = build_object_key(report_tenant, photo_id, ext)
        await run_in_threadpool(store.put, object_key, data, mime_type)

        record = PhotoRecord(
            photo_id=photo_id,
            report_id=report_id,
            tenant_id=report_tenant,
            uploaded_by=user.sub,
            mime_type=mime_type,
            file_size=len(data),
            object_key=object_key,
            status=PhotoStatus.STORED,
            uploaded_at=datetime.now(UTC),
        )
        try:
            repo.save(record, max_per_report=settings.max_photos_per_report)
        except Exception:
            await run_in_threadpool(store.delete, object_key)
            raise

        response.headers["Location"] = f"/v1/api/locations/{report_id}/photos"
        return PhotoOut.model_validate(record)

    @app.get(
        "/v1/api/locations/{report_id}/photos",
        response_model=PhotoListOut,
        tags=["photos"],
    )
    def list_photos(
        report_id: UUID,
        request: Request,
        user: CurrentUser,
        repo: Annotated[PhotoRepository, Depends(get_photo_repo)],
        verifier: Annotated[ReportVerifier, Depends(get_report_verifier)],
        limit: Annotated[int, Query(ge=1, le=100)] = 20,
        authorization: Annotated[str | None, Header()] = None,
    ) -> PhotoListOut:
        tenant_scope = None if user.is_admin else user.tenant_id
        repo.ensure_report_access(report_id, tenant_id=tenant_scope)
        verified = verifier.verify_report(
            report_id,
            authorization=authorization,
            request_id=getattr(request.state, "request_id", None),
        )
        if (
            verified is not None
            and not user.is_admin
            and verified.tenant_id is not None
            and verified.tenant_id != user.tenant_id
        ):
            raise _report_not_found()
        records, total = repo.list_for_report(
            report_id=report_id,
            tenant_id=tenant_scope,
            limit=limit,
        )
        return PhotoListOut(
            items=[PhotoOut.model_validate(r) for r in records],
            total=total,
        )

    @app.delete(
        "/v1/api/photos/{photo_id}",
        status_code=status.HTTP_204_NO_CONTENT,
        tags=["photos"],
    )
    def delete_photo(
        photo_id: UUID,
        user: CurrentUser,
        store: Annotated[ObjectStore, Depends(get_object_store)],
        repo: Annotated[PhotoRepository, Depends(get_photo_repo)],
    ) -> Response:
        record = repo.get(photo_id)
        if record is None or (not user.is_admin and record.tenant_id != user.tenant_id):
            raise _photo_not_found()
        if not user.can_delete(record.uploaded_by):
            raise ProblemError(
                403,
                "forbidden",
                "Forbidden",
                "You do not have permission to delete this photo attachment.",
            )
        store.delete(record.object_key)
        repo.delete(photo_id)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    return app


app = create_app()
