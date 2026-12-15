"""Unit, security, S3 adapter and OpenAPI contract tests for `photo-svc` (Feature 19)."""

import struct
import time
import zlib
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock
from uuid import uuid4

import jwt
import pytest
import yaml
from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app.auth import TokenVerifier, get_verifier
from app.config import Settings, get_settings
from app.main import create_app
from app.storage import (
    InMemoryObjectStore,
    PhotoRepository,
    S3ObjectStore,
    get_object_store,
    get_photo_repo,
)

SPEC_FILE = Path(__file__).resolve().parents[3] / "docs" / "api" / "photo-svc.yaml"
HTTP_METHODS = {"get", "put", "post", "delete", "patch"}


def _tiny_png() -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        body = tag + data
        crc = struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)
        return struct.pack(">I", len(data)) + body + crc

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(b"\x00\xff\x00\x00"))
        + chunk(b"IEND", b"")
    )


TINY_PNG = _tiny_png()
TINY_JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"
TINY_WEBP = b"RIFF\x14\x00\x00\x00WEBPVP8 \x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
FAKE_EXE = b"MZ\x90\x00" + b"\x00" * 64


@pytest.fixture(scope="module")
def rsa_keys() -> tuple[bytes, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub = (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    return priv, pub


def _make_token(
    priv_pem: bytes,
    *,
    sub: str = "user-1",
    role: str = "citizen",
    tenant_id: str = "yaounde-1",
    exp_offset: int = 600,
) -> str:
    now = int(time.time())
    claims: dict[str, Any] = {
        "sub": sub,
        "role": role,
        "tenant_id": tenant_id,
        "iss": "dwms-auth-service",
        "aud": "dwms-microservices",
        "iat": now,
        "exp": now + exp_offset,
    }
    return jwt.encode(claims, priv_pem, algorithm="RS256")


@pytest.fixture
def env(rsa_keys: tuple[bytes, str]) -> tuple[TestClient, InMemoryObjectStore, bytes]:
    priv_pem, pub_pem = rsa_keys
    store = InMemoryObjectStore()
    repo = PhotoRepository()
    settings = Settings(storage_backend="memory", auth_public_key=pub_pem, photo_max_bytes=1024)
    verifier = TokenVerifier(
        issuer=settings.jwt_issuer,
        audience=settings.jwt_audience,
        leeway_seconds=settings.jwt_leeway_seconds,
        public_key_pem=pub_pem,
    )
    app = create_app()
    app.dependency_overrides[get_object_store] = lambda: store
    app.dependency_overrides[get_photo_repo] = lambda: repo
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_verifier] = lambda: verifier
    return TestClient(app), store, priv_pem


def test_healthz_reflects_storage_state(
    env: tuple[TestClient, InMemoryObjectStore, bytes],
) -> None:
    client, store, _ = env
    assert client.get("/healthz").status_code == 200
    store.healthy = False
    res = client.get("/healthz")
    assert res.status_code == 503
    assert res.json() == {"status": "degraded", "storage": "unreachable"}


@pytest.mark.parametrize(
    ("payload", "expected_mime", "ext"),
    [
        (TINY_PNG, "image/png", ".png"),
        (TINY_JPEG, "image/jpeg", ".jpg"),
        (TINY_WEBP, "image/webp", ".webp"),
    ],
)
def test_upload_photo_first_and_report_linked(
    env: tuple[TestClient, InMemoryObjectStore, bytes],
    payload: bytes,
    expected_mime: str,
    ext: str,
) -> None:
    client, store, priv = env
    token = _make_token(priv)
    report_id = str(uuid4())

    r1 = client.post(
        "/photos",
        headers={"Authorization": f"Bearer {token}"},
        files={"file": ("evidence.bin", payload, "application/octet-stream")},
    )
    assert r1.status_code == 201
    body1 = r1.json()
    assert body1["report_id"] is None
    assert body1["content_type"] == expected_mime
    assert body1["object_key"].startswith("tenants/yaounde-1/photos/")
    assert body1["object_key"].endswith(ext)
    assert store.get_bytes(body1["object_key"]) == payload

    r2 = client.post(
        "/photos",
        headers={"Authorization": f"Bearer {token}"},
        data={"report_id": report_id},
        files={"file": ("pile.png", payload, expected_mime)},
    )
    assert r2.status_code == 201
    assert r2.json()["report_id"] == report_id

    listed = client.get(
        "/photos",
        params={"report_id": report_id},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert listed.status_code == 200
    assert listed.json()["total"] == 1
    assert listed.json()["items"][0]["id"] == r2.json()["id"]


def test_security_rejects_spoofed_mime_oversize_and_sanitises_filenames(
    env: tuple[TestClient, InMemoryObjectStore, bytes],
) -> None:
    client, _, priv = env
    headers = {"Authorization": f"Bearer {_make_token(priv)}"}

    spoofed = client.post(
        "/photos",
        headers=headers,
        files={"file": ("photo.png", FAKE_EXE, "image/png")},
    )
    assert spoofed.status_code == 415
    assert spoofed.headers["content-type"].startswith("application/problem+json")

    empty = client.post(
        "/photos",
        headers=headers,
        files={"file": ("empty.png", b"", "image/png")},
    )
    assert empty.status_code == 400

    oversize = client.post(
        "/photos",
        headers=headers,
        files={"file": ("big.png", TINY_PNG + b"0" * 2048, "image/png")},
    )
    assert oversize.status_code == 413

    traversal = client.post(
        "/photos",
        headers=headers,
        files={"file": ("../../etc/passwd.png.php", TINY_PNG, "image/png")},
    )
    assert traversal.status_code == 201
    assert ".." not in traversal.text
    assert "etc/passwd" not in traversal.text
    assert ".php" not in traversal.text


def test_auth_and_district_isolation(
    env: tuple[TestClient, InMemoryObjectStore, bytes],
) -> None:
    client, store, priv = env
    tok_a1 = _make_token(priv, sub="citizen-a1", tenant_id="yaounde-1")
    tok_a2 = _make_token(priv, sub="citizen-a2", tenant_id="yaounde-1")
    tok_sup = _make_token(priv, sub="sup-a", role="supervisor", tenant_id="yaounde-1")
    tok_b = _make_token(priv, sub="citizen-b", tenant_id="douala-2")
    tok_admin = _make_token(priv, sub="root", role="admin", tenant_id="hq")

    assert client.get("/photos").status_code == 401
    expired = _make_token(priv, exp_offset=-120)
    assert client.get("/photos", headers={"Authorization": f"Bearer {expired}"}).status_code == 401
    hs256 = jwt.encode({"sub": "x"}, "test-hs256-secret-at-least-32-bytes-long", algorithm="HS256")
    assert client.get("/photos", headers={"Authorization": f"Bearer {hs256}"}).status_code == 401

    created = client.post(
        "/photos",
        headers={"Authorization": f"Bearer {tok_a1}"},
        files={"file": ("bin.png", TINY_PNG, "image/png")},
    ).json()
    photo_id = created["id"]

    # Cross-district user sees 404 on get/delete and 0 items on list
    assert (
        client.get(f"/photos/{photo_id}", headers={"Authorization": f"Bearer {tok_b}"}).status_code
        == 404
    )
    assert (
        client.delete(
            f"/photos/{photo_id}", headers={"Authorization": f"Bearer {tok_b}"}
        ).status_code
        == 404
    )
    assert client.get("/photos", headers={"Authorization": f"Bearer {tok_b}"}).json()["total"] == 0

    # Admin can inspect across districts
    assert (
        client.get(
            f"/photos/{photo_id}", headers={"Authorization": f"Bearer {tok_admin}"}
        ).status_code
        == 200
    )

    # Different citizen in same district cannot delete (403), but district supervisor can (204)
    assert (
        client.delete(
            f"/photos/{photo_id}", headers={"Authorization": f"Bearer {tok_a2}"}
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"/photos/{photo_id}", headers={"Authorization": f"Bearer {tok_sup}"}
        ).status_code
        == 204
    )
    assert store.get_bytes(created["object_key"]) is None
    assert (
        client.get(f"/photos/{photo_id}", headers={"Authorization": f"Bearer {tok_a1}"}).status_code
        == 404
    )


def test_s3_object_store_adapter() -> None:
    s3_mock = MagicMock()
    adapter = S3ObjectStore(bucket="dwms-photos", region="us-east-1", client=s3_mock)
    adapter.put("tenants/y1/photos/p.png", TINY_PNG, "image/png")
    s3_mock.put_object.assert_called_once_with(
        Bucket="dwms-photos",
        Key="tenants/y1/photos/p.png",
        Body=TINY_PNG,
        ContentType="image/png",
    )
    assert adapter.ping() is True
    s3_mock.head_bucket.side_effect = ClientError(
        {"Error": {"Code": "500", "Message": "down"}}, "HeadBucket"
    )
    assert adapter.ping() is False


def test_openapi_contract_documents_401_on_every_photo_operation() -> None:
    spec = yaml.safe_load(SPEC_FILE.read_text(encoding="utf-8"))
    assert str(spec.get("openapi", "")).startswith("3.1")
    photo_paths = {p: ops for p, ops in spec.get("paths", {}).items() if "photo" in p}
    assert photo_paths
    for path, ops in photo_paths.items():
        for method, op in ops.items():
            if method in HTTP_METHODS:
                codes = {str(c) for c in op.get("responses", {})}
                assert "401" in codes, f"{method.upper()} {path} missing 401"
