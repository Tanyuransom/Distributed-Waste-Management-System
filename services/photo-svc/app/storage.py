"""S3-compatible object storage adapter and photo metadata repository."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from functools import lru_cache
from threading import Lock
from typing import Any, Protocol
from uuid import UUID

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from app.config import get_settings
from app.problems import ProblemError


class PhotoStatus(StrEnum):
    STORED = "stored"
    PROCESSING = "processing"
    READY = "ready"
    REJECTED = "rejected"


@dataclass(frozen=True)
class PhotoRecord:
    id: UUID
    report_id: UUID | None
    tenant_id: str
    uploaded_by: str
    content_type: str
    size_bytes: int
    object_key: str
    status: PhotoStatus
    created_at: datetime


class ObjectStore(Protocol):
    def put(self, key: str, data: bytes, content_type: str) -> None: ...
    def delete(self, key: str) -> None: ...
    def ping(self) -> bool: ...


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
    """Thread-safe metadata index (extensible to persistent DB / Feature 18 linkage)."""

    def __init__(self) -> None:
        self._records: dict[UUID, PhotoRecord] = {}
        self._lock = Lock()

    def save(self, record: PhotoRecord) -> None:
        with self._lock:
            self._records[record.id] = record

    def get(self, photo_id: UUID) -> PhotoRecord | None:
        with self._lock:
            return self._records.get(photo_id)

    def delete(self, photo_id: UUID) -> None:
        with self._lock:
            self._records.pop(photo_id, None)

    def list_for_principal(
        self,
        *,
        tenant_id: str | None,
        report_id: UUID | None,
        limit: int,
    ) -> tuple[list[PhotoRecord], int]:
        with self._lock:
            matched = [
                r
                for r in self._records.values()
                if (tenant_id is None or r.tenant_id == tenant_id)
                and (report_id is None or r.report_id == report_id)
            ]
        matched.sort(key=lambda r: r.created_at, reverse=True)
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
