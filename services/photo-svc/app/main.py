"""FastAPI entry point and HTTP routes for `photo-svc` (Feature 19)."""

from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import Depends, FastAPI, File, Form, Query, Response, UploadFile, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from app.auth import CurrentUser
from app.config import Settings, get_settings
from app.problems import ProblemError, register_problem_handlers
from app.storage import (
    ObjectStore,
    PhotoRecord,
    PhotoRepository,
    PhotoStatus,
    get_object_store,
    get_photo_repo,
)
from app.validation import build_object_key, detect_image_type


class HealthOut(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["ok", "degraded"]
    storage: Literal["ok", "unreachable"]


class PhotoOut(BaseModel):
    model_config = ConfigDict(from_attributes=True, extra="forbid")
    id: UUID
    report_id: UUID | None
    tenant_id: str
    uploaded_by: str
    content_type: str
    size_bytes: int
    object_key: str
    status: PhotoStatus
    created_at: datetime


class PhotoListOut(BaseModel):
    model_config = ConfigDict(extra="forbid")
    items: list[PhotoOut]
    total: int


def _parse_optional_uuid(raw: str | None) -> UUID | None:
    if raw is None or not raw.strip():
        return None
    try:
        return UUID(raw.strip())
    except ValueError as exc:
        raise ProblemError(
            422,
            "validation-error",
            "Validation error",
            "report_id must be a valid UUID.",
            extra={"errors": [{"field": "report_id", "message": "Invalid UUID format."}]},
        ) from exc


def _not_found() -> ProblemError:
    return ProblemError(
        404,
        "not-found",
        "Photo not found",
        "No photo with this identifier exists in your district.",
    )


def create_app() -> FastAPI:
    app = FastAPI(
        title="DWMS Photo Attachment Service API",
        version="0.1.0",
    )
    register_problem_handlers(app)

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
        "/photos",
        response_model=PhotoOut,
        status_code=status.HTTP_201_CREATED,
        tags=["photos"],
    )
    async def upload_photo(
        user: CurrentUser,
        response: Response,
        file: Annotated[UploadFile, File()],
        store: Annotated[ObjectStore, Depends(get_object_store)],
        repo: Annotated[PhotoRepository, Depends(get_photo_repo)],
        settings: Annotated[Settings, Depends(get_settings)],
        report_id: Annotated[str | None, Form()] = None,
    ) -> PhotoOut:
        parsed_report_id = _parse_optional_uuid(report_id)
        data = await file.read(settings.photo_max_bytes + 1)
        content_type, ext = detect_image_type(data, max_bytes=settings.photo_max_bytes)

        photo_id = uuid4()
        object_key = build_object_key(user.tenant_id, photo_id, ext)
        store.put(object_key, data, content_type)

        record = PhotoRecord(
            id=photo_id,
            report_id=parsed_report_id,
            tenant_id=user.tenant_id,
            uploaded_by=user.sub,
            content_type=content_type,
            size_bytes=len(data),
            object_key=object_key,
            status=PhotoStatus.STORED,
            created_at=datetime.now(UTC),
        )
        try:
            repo.save(record)
        except Exception:
            store.delete(object_key)
            raise

        response.headers["Location"] = f"/photos/{photo_id}"
        return PhotoOut.model_validate(record)

    @app.get("/photos", response_model=PhotoListOut, tags=["photos"])
    def list_photos(
        user: CurrentUser,
        repo: Annotated[PhotoRepository, Depends(get_photo_repo)],
        report_id: Annotated[UUID | None, Query()] = None,
        limit: Annotated[int, Query(ge=1, le=100)] = 20,
    ) -> PhotoListOut:
        tenant_scope = None if user.is_admin else user.tenant_id
        records, total = repo.list_for_principal(
            tenant_id=tenant_scope,
            report_id=report_id,
            limit=limit,
        )
        return PhotoListOut(
            items=[PhotoOut.model_validate(r) for r in records],
            total=total,
        )

    @app.get("/photos/{photo_id}", response_model=PhotoOut, tags=["photos"])
    def get_photo(
        photo_id: UUID,
        user: CurrentUser,
        repo: Annotated[PhotoRepository, Depends(get_photo_repo)],
    ) -> PhotoOut:
        record = repo.get(photo_id)
        if record is None or (not user.is_admin and record.tenant_id != user.tenant_id):
            raise _not_found()
        return PhotoOut.model_validate(record)

    @app.delete(
        "/photos/{photo_id}",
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
            raise _not_found()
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
