"""S3-compatible object storage adapter, report verifier, and photo metadata repository."""

import json
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from functools import lru_cache
from threading import Lock
from typing import Any, Protocol
from urllib.error import HTTPError, URLError
from urllib.request import Request as UrlRequest
from urllib.request import urlopen
from uuid import UUID

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from app.config import get_settings
from app.problems import ProblemError
from app.validation import ImageMimeType


class PhotoStatus(StrEnum):
    STORED = "stored"
    PROCESSING = "processing"
    READY = "ready"
    REJECTED = "rejected"


@dataclass(frozen=True)
class PhotoRecord:
    photo_id: UUID
    report_id: UUID
    tenant_id: str
    uploaded_by: str
    mime_type: ImageMimeType
    file_size: int
    object_key: str
    status: PhotoStatus
    uploaded_at: datetime


class ObjectStore(Protocol):
    def put(self, key: str, data: bytes, content_type: str) -> None: ...
    def delete(self, key: str) -> None: ...
    def ping(self) -> bool: ...


@dataclass(frozen=True)
class VerifiedReport:
    """Authoritative report metadata returned by Feature 18 during verification."""

    tenant_id: str | None = None
    status: str | None = None


class ReportVerifier(Protocol):
    def verify_report(
        self,
        report_id: UUID,
        *,
        authorization: str | None = None,
        request_id: str | None = None,
    ) -> VerifiedReport | None: ...


class NoopReportVerifier:
    """Explicit no-op verifier used only in isolated unit/contract test runs."""

    def verify_report(
        self,
        report_id: UUID,
        *,
        authorization: str | None = None,
        request_id: str | None = None,
    ) -> VerifiedReport | None:
        return None


class FailClosedReportVerifier:
    """Fails closed when Feature 18 verification is required (e.g. `STORAGE_BACKEND=s3`)
    but `LOCATIONS_SERVICE_URL` has not been configured."""

    def verify_report(
        self,
        report_id: UUID,
        *,
        authorization: str | None = None,
        request_id: str | None = None,
    ) -> VerifiedReport | None:
        raise ProblemError(
            503,
            "report-verification-not-configured",
            "Report verification is not configured",
            "Set LOCATIONS_SERVICE_URL (or REPORT_VERIFICATION=off for isolated local tests).",
        )


class HttpReportVerifier:
    """Verifies `report_id` existence and tenant visibility via Feature 18 HTTP API."""

    def __init__(
        self,
        base_url: str,
        *,
        timeout_seconds: float = 3.0,
        report_path: str = "/reports/{report_id}",
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout_seconds
        self._report_path = "/" + report_path.lstrip("/")

    def verify_report(
        self,
        report_id: UUID,
        *,
        authorization: str | None = None,
        request_id: str | None = None,
    ) -> VerifiedReport:
        path = self._report_path.format(report_id=report_id)
        url = f"{self._base_url}{path}"
        headers: dict[str, str] = {"Accept": "application/json"}
        if authorization:
            headers["Authorization"] = authorization
        if request_id:
            headers["X-Request-Id"] = request_id
        req = UrlRequest(url, headers=headers, method="GET")
        try:
            with urlopen(req, timeout=self._timeout) as resp:
                if resp.status >= 400:
                    raise _report_not_found()
                raw_body = resp.read(65536)
        except HTTPError as exc:
            if exc.code in {403, 404}:
                raise _report_not_found() from exc
            if exc.code == 401:
                raise ProblemError(
                    401,
                    "unauthorized",
                    "Authentication required",
                    "Report verification rejected bearer credentials.",
                    headers={"WWW-Authenticate": "Bearer"},
                ) from exc
            raise ProblemError(
                503,
                "report-service-unavailable",
                "Waste Report API unavailable",
                "Could not verify report reference with Feature 18.",
            ) from exc
        except TimeoutError as exc:
            raise ProblemError(
                504,
                "report-service-timeout",
                "Waste Report API timeout",
                "Timed out while verifying report reference with Feature 18.",
            ) from exc
        except URLError as exc:
            if isinstance(exc.reason, TimeoutError):
                raise ProblemError(
                    504,
                    "report-service-timeout",
                    "Waste Report API timeout",
                    "Timed out while verifying report reference with Feature 18.",
                ) from exc
            raise ProblemError(
                503,
                "report-service-unavailable",
                "Waste Report API unavailable",
                "Could not reach Feature 18 to verify report reference.",
            ) from exc
        return _parse_verified_report(raw_body)


def _parse_verified_report(raw_body: bytes) -> VerifiedReport:
    if not raw_body:
        return VerifiedReport()
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return VerifiedReport()
    if not isinstance(payload, dict):
        return VerifiedReport()
    raw_tenant = payload.get("tenant_id")
    raw_status = payload.get("status")
    tenant_id = raw_tenant.strip() if isinstance(raw_tenant, str) and raw_tenant.strip() else None
    status_val = raw_status.strip() if isinstance(raw_status, str) and raw_status.strip() else None
    return VerifiedReport(tenant_id=tenant_id, status=status_val)


def _report_not_found() -> ProblemError:
    return ProblemError(
        404,
        "report-not-found",
        "Report not found",
        "No waste report with this identifier exists in your district.",
    )


class S3ObjectStore:
    """S3 / MinIO object-storage backend."""

    def __init__(
        self,
        *,
        bucket: str,
        region: str,
        endpoint_url: str | None = None,
        access_key_id: str | None = None,
        secret_access_key: str | None = None,
        client: Any | None = None,
    ) -> None:
        self._bucket = bucket
        self._client = client or boto3.client(
            "s3",
            region_name=region,
            endpoint_url=endpoint_url,
            aws_access_key_id=access_key_id,
            aws_secret_access_key=secret_access_key,
        )

    def put(self, key: str, data: bytes, content_type: str) -> None:
        try:
            self._client.put_object(
                Bucket=self._bucket,
                Key=key,
                Body=data,
                ContentType=content_type,
            )
        except (BotoCoreError, ClientError) as exc:
            raise ProblemError(
                503,
                "storage-unavailable",
                "Object storage unavailable",
                "Could not write photo object to S3 storage.",
            ) from exc

    def delete(self, key: str) -> None:
        try:
            self._client.delete_object(Bucket=self._bucket, Key=key)
        except (BotoCoreError, ClientError) as exc:
            raise ProblemError(
                503,
                "storage-unavailable",
                "Object storage unavailable",
                "Could not delete photo object from S3 storage.",
            ) from exc

    def ping(self) -> bool:
        try:
            self._client.head_bucket(Bucket=self._bucket)
            return True
        except (BotoCoreError, ClientError):
            return False


class InMemoryObjectStore:
    """Thread-safe in-memory object store for unit testing and isolated local runs."""

    def __init__(self, *, healthy: bool = True) -> None:
        self._objects: dict[str, tuple[bytes, str]] = {}
        self._lock = Lock()
        self.healthy = healthy

    def put(self, key: str, data: bytes, content_type: str) -> None:
        if not self.healthy:
            raise ProblemError(503, "storage-unavailable", "Object storage unavailable")
        with self._lock:
            self._objects[key] = (data, content_type)

    def delete(self, key: str) -> None:
        if not self.healthy:
            raise ProblemError(503, "storage-unavailable", "Object storage unavailable")
        with self._lock:
            self._objects.pop(key, None)

    def get_bytes(self, key: str) -> bytes | None:
        with self._lock:
            entry = self._objects.get(key)
            return entry[0] if entry else None

    def ping(self) -> bool:
        return self.healthy


class PhotoRepository:
    """Thread-safe metadata index enforcing tenant-scoped report linkage."""

    def __init__(self) -> None:
        self._records: dict[UUID, PhotoRecord] = {}
        self._report_tenants: dict[UUID, str] = {}
        self._lock = Lock()

    def get_report_tenant(self, report_id: UUID) -> str | None:
        with self._lock:
            return self._report_tenants.get(report_id)

    def ensure_report_access(self, report_id: UUID, *, tenant_id: str | None) -> None:
        if tenant_id is None:
            return
        with self._lock:
            owner = self._report_tenants.get(report_id)
            if owner is not None and owner != tenant_id:
                raise _report_not_found()

    def save(self, record: PhotoRecord, *, max_per_report: int | None = None) -> None:
        with self._lock:
            owner = self._report_tenants.get(record.report_id)
            if owner is not None and owner != record.tenant_id:
                raise _report_not_found()
            if max_per_report is not None:
                current_count = sum(
                    1 for r in self._records.values() if r.report_id == record.report_id
                )
                if current_count >= max_per_report:
                    raise ProblemError(
                        409,
                        "photo-limit-exceeded",
                        "Photo limit exceeded",
                        f"A report may have at most {max_per_report} photo attachments.",
                    )
            self._report_tenants[record.report_id] = record.tenant_id
            self._records[record.photo_id] = record

    def get(self, photo_id: UUID) -> PhotoRecord | None:
        with self._lock:
            return self._records.get(photo_id)

    def delete(self, photo_id: UUID) -> None:
        with self._lock:
            self._records.pop(photo_id, None)

    def list_for_report(
        self,
        *,
        report_id: UUID,
        tenant_id: str | None,
        limit: int,
    ) -> tuple[list[PhotoRecord], int]:
        with self._lock:
            if tenant_id is not None:
                owner = self._report_tenants.get(report_id)
                if owner is not None and owner != tenant_id:
                    raise _report_not_found()
            matched = [
                r
                for r in self._records.values()
                if r.report_id == report_id and (tenant_id is None or r.tenant_id == tenant_id)
            ]
        matched.sort(key=lambda r: r.uploaded_at, reverse=True)
        return matched[:limit], len(matched)


@lru_cache
def get_object_store() -> ObjectStore:
    s = get_settings()
    if s.storage_backend == "memory":
        return InMemoryObjectStore()
    return S3ObjectStore(
        bucket=s.s3_bucket,
        region=s.s3_region,
        endpoint_url=s.s3_endpoint_url,
        access_key_id=s.s3_access_key_id,
        secret_access_key=s.s3_secret_access_key,
    )


@lru_cache
def get_photo_repo() -> PhotoRepository:
    return PhotoRepository()


@lru_cache
def get_report_verifier() -> ReportVerifier:
    s = get_settings()
    if s.report_verification == "off":
        return NoopReportVerifier()
    if s.locations_service_url:
        return HttpReportVerifier(
            s.locations_service_url,
            timeout_seconds=s.locations_timeout_seconds,
            report_path=s.locations_report_path,
        )
    if s.report_verification == "required" or s.storage_backend == "s3":
        return FailClosedReportVerifier()
    return NoopReportVerifier()
