"""Unit, security, S3 adapter, Feature 18 verifier and OpenAPI contract tests for `photo-svc`."""

import json
import struct
import time
import zlib
from email.message import Message
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError
from uuid import UUID, uuid4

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
    FailClosedReportVerifier,
    HttpReportVerifier,
    InMemoryObjectStore,
    NoopReportVerifier,
    PhotoRepository,
    ReportVerifier,
    S3ObjectStore,
    VerifiedReport,
    get_object_store,
    get_photo_repo,
    get_report_verifier,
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


def _tiny_jpeg() -> bytes:
    app0 = b"\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    dqt = b"\xff\xdb\x00\x43\x00" + (b"\x08" * 64)
    sof0 = b"\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x11\x00"
    dht_dc = b"\xff\xc4\x00\x14\x00\x01" + (b"\x00" * 15) + b"\x00"
    dht_ac = b"\xff\xc4\x00\x14\x10\x01" + (b"\x00" * 15) + b"\x00"
    sos = b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00\x3f"
    return b"\xff\xd8" + app0 + dqt + sof0 + dht_dc + dht_ac + sos + b"\xff\xd9"


def _tiny_webp() -> bytes:
    vp8 = (
        b"\x30\x01\x00\x9d\x01\x2a\x01\x00\x01\x00\x00\x34\x25\x9f\x00\x03\x70\x00\xfe\xfb\x94\x00"
    )
    riff_len = struct.pack("<I", 12 + len(vp8))
    chunk_len = struct.pack("<I", len(vp8))
    return b"RIFF" + riff_len + b"WEBP" + b"VP8 " + chunk_len + vp8


TINY_PNG = _tiny_png()
TINY_JPEG = _tiny_jpeg()
TINY_WEBP = _tiny_webp()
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
def env(
    rsa_keys: tuple[bytes, str],
) -> tuple[TestClient, InMemoryObjectStore, PhotoRepository, bytes]:
    priv_pem, pub_pem = rsa_keys
    store = InMemoryObjectStore()
    repo = PhotoRepository()
    report_verifier: ReportVerifier = NoopReportVerifier()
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
    app.dependency_overrides[get_report_verifier] = lambda: report_verifier
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_verifier] = lambda: verifier
    return TestClient(app), store, repo, priv_pem


def test_healthz_reflects_storage_state_and_echoes_request_id(
    env: tuple[TestClient, InMemoryObjectStore, PhotoRepository, bytes],
) -> None:
    client, store, _, _ = env
    ok = client.get("/healthz", headers={"X-Request-Id": "req-health-001"})
    assert ok.status_code == 200
    assert ok.headers["X-Request-Id"] == "req-health-001"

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
def test_upload_and_list_for_report_match_doc_contract(
    env: tuple[TestClient, InMemoryObjectStore, PhotoRepository, bytes],
    payload: bytes,
    expected_mime: str,
    ext: str,
) -> None:
    client, store, repo, priv = env
    token = _make_token(priv)
    report_id = str(uuid4())

    empty_list = client.get(
        f"/v1/api/locations/{report_id}/photos",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert empty_list.status_code == 200
    assert empty_list.json() == {"items": [], "total": 0}

    uploaded = client.post(
        f"/v1/api/locations/{report_id}/photos",
        headers={"Authorization": f"Bearer {token}", "X-Request-Id": "req-upload-123"},
        files={"file": ("evidence.bin", payload, "application/octet-stream")},
    )
    assert uploaded.status_code == 201
    assert uploaded.headers["Location"] == f"/v1/api/locations/{report_id}/photos"
    assert uploaded.headers["X-Request-Id"] == "req-upload-123"

    body = uploaded.json()
    assert set(body.keys()) == {"photo_id", "report_id", "mime_type", "file_size", "uploaded_at"}
    assert "object_key" not in body
    assert body["report_id"] == report_id
    assert body["mime_type"] == expected_mime
    assert body["file_size"] == len(payload)

    record = repo.get(UUID(body["photo_id"]))
    assert record is not None
    assert record.object_key.startswith("tenants/yaounde-1/photos/")
    assert record.object_key.endswith(ext)
    assert store.get_bytes(record.object_key) == payload

    listed = client.get(
        f"/v1/api/locations/{report_id}/photos",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert listed.status_code == 200
    assert listed.json()["total"] == 1
    assert listed.json()["items"][0]["photo_id"] == body["photo_id"]


def test_security_rejects_spoofed_mime_oversize_invalid_report_and_sanitises_filenames(
    env: tuple[TestClient, InMemoryObjectStore, PhotoRepository, bytes],
) -> None:
    client, _, repo, priv = env
    headers = {"Authorization": f"Bearer {_make_token(priv)}", "X-Request-Id": "req-sec-01"}
    report_id = str(uuid4())

    bad_uuid = client.post(
        "/v1/api/locations/not-a-uuid/photos",
        headers=headers,
        files={"file": ("photo.png", TINY_PNG, "image/png")},
    )
    assert bad_uuid.status_code == 422
    assert bad_uuid.json()["request_id"] == "req-sec-01"

    spoofed = client.post(
        f"/v1/api/locations/{report_id}/photos",
        headers=headers,
        files={"file": ("photo.png", FAKE_EXE, "image/png")},
    )
    assert spoofed.status_code == 415
    assert spoofed.headers["content-type"].startswith("application/problem+json")

    for poly_name, poly_bytes, poly_mime in [
        ("x.jpg", b"\xff\xd8\xff\xe0" + b"<html><script>alert(1)</script></html>", "image/jpeg"),
        ("c.jpg", b"\xff\xd8\xff\xfe\x00\x12<html>bad</html>\xff\xd9", "image/jpeg"),
        ("t.jpg", TINY_JPEG + b"<script>alert(1)</script>", "image/jpeg"),
        ("x.png", b"\x89PNG\r\n\x1a\n<html><script>alert(1)</script></html>", "image/png"),
        ("trail.png", TINY_PNG + b"<script>alert(1)</script>", "image/png"),
        (
            "bad_idat.png",
            b"\x89PNG\r\n\x1a\n"
            + struct.pack(">I", 13)
            + b"IHDR"
            + struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
            + struct.pack(
                ">I",
                zlib.crc32(b"IHDR" + struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)) & 0xFFFFFFFF,
            )
            + struct.pack(">I", 25)
            + b"IDAT<script>alert(1)</script>"
            + struct.pack(">I", zlib.crc32(b"IDAT<script>alert(1)</script>") & 0xFFFFFFFF)
            + struct.pack(">I", 0)
            + b"IEND"
            + struct.pack(">I", zlib.crc32(b"IEND") & 0xFFFFFFFF),
            "image/png",
        ),
        ("x.webp", b"RIFF\x24\x00\x00\x00WEBP<html><script>alert(1)</script>", "image/webp"),
    ]:
        poly = client.post(
            f"/v1/api/locations/{report_id}/photos",
            headers=headers,
            files={"file": (poly_name, poly_bytes, poly_mime)},
        )
        assert poly.status_code == 415, f"polyglot {poly_name} was not rejected"

    empty = client.post(
        f"/v1/api/locations/{report_id}/photos",
        headers=headers,
        files={"file": ("empty.png", b"", "image/png")},
    )
    assert empty.status_code == 400

    oversize = client.post(
        f"/v1/api/locations/{report_id}/photos",
        headers=headers,
        files={"file": ("big.png", TINY_PNG + b"0" * 2048, "image/png")},
    )
    assert oversize.status_code == 413

    traversal = client.post(
        f"/v1/api/locations/{report_id}/photos",
        headers=headers,
        files={"file": ("../../etc/passwd.png.php", TINY_PNG, "image/png")},
    )
    assert traversal.status_code == 201
    assert ".." not in traversal.text
    assert "etc/passwd" not in traversal.text
    assert ".php" not in traversal.text
    stored = repo.get(UUID(traversal.json()["photo_id"]))
    assert stored is not None
    assert ".." not in stored.object_key
    assert ".php" not in stored.object_key


def test_auth_and_district_isolation_across_upload_list_and_delete(
    env: tuple[TestClient, InMemoryObjectStore, PhotoRepository, bytes],
) -> None:
    client, store, repo, priv = env
    tok_a1 = _make_token(priv, sub="citizen-a1", tenant_id="yaounde-1")
    tok_a2 = _make_token(priv, sub="citizen-a2", tenant_id="yaounde-1")
    tok_sup = _make_token(priv, sub="sup-a", role="supervisor", tenant_id="yaounde-1")
    tok_b = _make_token(priv, sub="citizen-b", tenant_id="douala-2")
    tok_admin = _make_token(priv, sub="root", role="admin", tenant_id="hq")
    report_id = str(uuid4())
    list_path = f"/v1/api/locations/{report_id}/photos"

    assert client.get(list_path).status_code == 401
    expired = _make_token(priv, exp_offset=-120)
    assert client.get(list_path, headers={"Authorization": f"Bearer {expired}"}).status_code == 401
    hs256 = jwt.encode({"sub": "x"}, "test-hs256-secret-at-least-32-bytes-long", algorithm="HS256")
    assert client.get(list_path, headers={"Authorization": f"Bearer {hs256}"}).status_code == 401

    created = client.post(
        list_path,
        headers={"Authorization": f"Bearer {tok_a1}"},
        files={"file": ("bin.png", TINY_PNG, "image/png")},
    ).json()
    photo_id = created["photo_id"]
    record = repo.get(UUID(photo_id))
    assert record is not None

    # Cross-district user receives 404 on upload, list, and delete for tenant A's report/photo
    assert (
        client.post(
            list_path,
            headers={"Authorization": f"Bearer {tok_b}"},
            files={"file": ("bin.png", TINY_PNG, "image/png")},
        ).status_code
        == 404
    )
    assert client.get(list_path, headers={"Authorization": f"Bearer {tok_b}"}).status_code == 404
    assert (
        client.delete(
            f"/v1/api/photos/{photo_id}",
            headers={"Authorization": f"Bearer {tok_b}"},
        ).status_code
        == 404
    )

    # Admin can inspect across districts
    admin_list = client.get(list_path, headers={"Authorization": f"Bearer {tok_admin}"})
    assert admin_list.status_code == 200
    assert admin_list.json()["total"] == 1

    # Different citizen in same district cannot delete (403), but district supervisor can (204)
    assert (
        client.delete(
            f"/v1/api/photos/{photo_id}",
            headers={"Authorization": f"Bearer {tok_a2}"},
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"/v1/api/photos/{photo_id}",
            headers={"Authorization": f"Bearer {tok_sup}"},
        ).status_code
        == 204
    )
    assert store.get_bytes(record.object_key) is None
    assert (
        client.delete(
            f"/v1/api/photos/{photo_id}",
            headers={"Authorization": f"Bearer {tok_a1}"},
        ).status_code
        == 404
    )


def test_compensation_deletes_s3_object_when_metadata_persistence_fails(
    env: tuple[TestClient, InMemoryObjectStore, PhotoRepository, bytes],
) -> None:
    client, store, repo, priv = env
    token = _make_token(priv)
    report_id = str(uuid4())

    with (
        patch.object(repo, "save", side_effect=RuntimeError("db write failure")),
        pytest.raises(RuntimeError),
    ):
        client.post(
            f"/v1/api/locations/{report_id}/photos",
            headers={"Authorization": f"Bearer {token}"},
            files={"file": ("bin.png", TINY_PNG, "image/png")},
        )
    assert store._objects == {}


def test_http_report_verifier_maps_404_and_timeout() -> None:
    verifier = HttpReportVerifier("http://locations.local:8001", timeout_seconds=1.0)
    rid = uuid4()

    err_404 = HTTPError(
        url=f"http://locations.local:8001/reports/{rid}",
        code=404,
        msg="Not Found",
        hdrs=Message(),
        fp=None,
    )
    with patch("app.storage.urlopen", side_effect=err_404), pytest.raises(Exception) as exc404:
        verifier.verify_report(rid, authorization="Bearer tok", request_id="req-1")
    assert getattr(exc404.value, "status", None) == 404

    with (
        patch("app.storage.urlopen", side_effect=TimeoutError("timed out")),
        pytest.raises(Exception) as exc504,
    ):
        verifier.verify_report(rid)
    assert getattr(exc504.value, "status", None) == 504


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


def test_openapi_contract_matches_doc_endpoints_and_401_rule() -> None:
    spec = yaml.safe_load(SPEC_FILE.read_text(encoding="utf-8"))
    assert str(spec.get("openapi", "")).startswith("3.1")
    assert "request_id" in spec["components"]["schemas"]["Problem"]["required"]
    paths = spec.get("paths", {})
    assert set(paths.keys()) == {
        "/healthz",
        "/v1/api/locations/{report_id}/photos",
        "/v1/api/photos/{photo_id}",
    }
    photo_paths = {p: ops for p, ops in paths.items() if "photo" in p}
    assert photo_paths
    for path, ops in photo_paths.items():
        for method, op in ops.items():
            if method in HTTP_METHODS:
                codes = {str(c) for c in op.get("responses", {})}
                assert "401" in codes, f"{method.upper()} {path} missing 401"


def test_fail_closed_verifier_request_id_bounds_opaque_401_and_photo_cap(
    rsa_keys: tuple[bytes, str],
) -> None:
    priv_pem, pub_pem = rsa_keys

    # 1. Fail-closed outside memory tests when LOCATIONS_SERVICE_URL is unset
    get_settings.cache_clear()
    get_report_verifier.cache_clear()
    with patch(
        "app.storage.get_settings",
        return_value=Settings(storage_backend="s3", locations_service_url=None),
    ):
        get_report_verifier.cache_clear()
        verifier = get_report_verifier()
        assert isinstance(verifier, FailClosedReportVerifier)
        with pytest.raises(Exception) as closed_exc:
            verifier.verify_report(uuid4())
        assert getattr(closed_exc.value, "status", None) == 503

    with patch(
        "app.storage.get_settings",
        return_value=Settings(
            storage_backend="s3",
            locations_service_url=None,
            report_verification="off",
        ),
    ):
        get_report_verifier.cache_clear()
        assert isinstance(get_report_verifier(), NoopReportVerifier)
    get_report_verifier.cache_clear()

    # 2. Request-ID sanitisation, fixed 401 message, and per-report photo limit (409)
    store = InMemoryObjectStore()
    repo = PhotoRepository()
    settings = Settings(
        storage_backend="memory",
        auth_public_key=pub_pem,
        photo_max_bytes=1024,
        max_photos_per_report=2,
    )
    tok_verifier = TokenVerifier(
        issuer=settings.jwt_issuer,
        audience=settings.jwt_audience,
        leeway_seconds=settings.jwt_leeway_seconds,
        public_key_pem=pub_pem,
    )
    app = create_app()
    app.dependency_overrides[get_object_store] = lambda: store
    app.dependency_overrides[get_photo_repo] = lambda: repo
    app.dependency_overrides[get_report_verifier] = lambda: NoopReportVerifier()
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_verifier] = lambda: tok_verifier
    client = TestClient(app)

    report_id = str(uuid4())
    unsafe_req_id = "bad<script>" + ("x" * 200)
    unauth = client.get(
        f"/v1/api/locations/{report_id}/photos",
        headers={"Authorization": "Bearer garbage.jwt.value", "X-Request-Id": unsafe_req_id},
    )
    assert unauth.status_code == 401
    assert unauth.json()["detail"] == "Invalid or expired authentication token."
    assert unauth.json()["request_id"].startswith("req-")
    assert "<script>" not in unauth.headers["X-Request-Id"]

    tok = _make_token(priv_pem)
    for _ in range(2):
        ok = client.post(
            f"/v1/api/locations/{report_id}/photos",
            headers={"Authorization": f"Bearer {tok}"},
            files={"file": ("p.png", TINY_PNG, "image/png")},
        )
        assert ok.status_code == 201
    capped = client.post(
        f"/v1/api/locations/{report_id}/photos",
        headers={"Authorization": f"Bearer {tok}"},
        files={"file": ("p3.png", TINY_PNG, "image/png")},
    )
    assert capped.status_code == 409
    assert capped.json()["type"].endswith("/photo-limit-exceeded")


def test_admin_and_district_citizen_uploads_interoperate_in_both_orders_and_closed_reports_reject(
    rsa_keys: tuple[bytes, str],
) -> None:
    priv_pem, pub_pem = rsa_keys
    store = InMemoryObjectStore()
    repo = PhotoRepository()
    settings = Settings(storage_backend="memory", auth_public_key=pub_pem, photo_max_bytes=2048)
    tok_verifier = TokenVerifier(
        issuer=settings.jwt_issuer,
        audience=settings.jwt_audience,
        leeway_seconds=settings.jwt_leeway_seconds,
        public_key_pem=pub_pem,
    )

    report_states: dict[UUID, VerifiedReport] = {}

    class StubFeature18Verifier:
        def verify_report(
            self,
            report_id: UUID,
            *,
            authorization: str | None = None,
            request_id: str | None = None,
        ) -> VerifiedReport:
            return report_states[report_id]

    app = create_app()
    app.dependency_overrides[get_object_store] = lambda: store
    app.dependency_overrides[get_photo_repo] = lambda: repo
    app.dependency_overrides[get_report_verifier] = lambda: StubFeature18Verifier()
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_verifier] = lambda: tok_verifier
    client = TestClient(app)

    tok_admin = _make_token(priv_pem, sub="hq-admin", role="admin", tenant_id="hq")
    tok_citizen = _make_token(priv_pem, sub="cit-y1", role="citizen", tenant_id="yaounde-1")
    tok_other = _make_token(priv_pem, sub="cit-d2", role="citizen", tenant_id="douala-2")

    # Order 1: Admin ("hq") uploads first -> report stays owned by "yaounde-1"
    r1 = uuid4()
    report_states[r1] = VerifiedReport(tenant_id="yaounde-1", status="open")
    p1_admin = client.post(
        f"/v1/api/locations/{r1}/photos",
        headers={"Authorization": f"Bearer {tok_admin}"},
        files={"file": ("a.png", TINY_PNG, "image/png")},
    )
    assert p1_admin.status_code == 201
    rec1 = repo.get(UUID(p1_admin.json()["photo_id"]))
    assert rec1 is not None and rec1.tenant_id == "yaounde-1"
    assert rec1.object_key.startswith("tenants/yaounde-1/photos/")

    # Citizen of "yaounde-1" can list and upload a 2nd photo (zero-padded boundary still valid)
    c_list = client.get(
        f"/v1/api/locations/{r1}/photos",
        headers={"Authorization": f"Bearer {tok_citizen}"},
    )
    assert c_list.status_code == 200 and c_list.json()["total"] == 1

    p2_cit = client.post(
        f"/v1/api/locations/{r1}/photos",
        headers={"Authorization": f"Bearer {tok_citizen}"},
        files={"file": ("b.png", TINY_PNG + (b"\x00" * 64), "image/png")},
    )
    assert p2_cit.status_code == 201

    # Citizen of another district ("douala-2") still gets 404
    assert (
        client.get(
            f"/v1/api/locations/{r1}/photos",
            headers={"Authorization": f"Bearer {tok_other}"},
        ).status_code
        == 404
    )

    # Order 2: Citizen ("yaounde-1") uploads first -> Admin ("hq") can upload second and list all
    r2 = uuid4()
    report_states[r2] = VerifiedReport(tenant_id="yaounde-1", status="open")
    first_cit = client.post(
        f"/v1/api/locations/{r2}/photos",
        headers={"Authorization": f"Bearer {tok_citizen}"},
        files={"file": ("c1.png", TINY_PNG, "image/png")},
    )
    assert first_cit.status_code == 201

    second_admin = client.post(
        f"/v1/api/locations/{r2}/photos",
        headers={"Authorization": f"Bearer {tok_admin}"},
        files={"file": ("c2.png", TINY_PNG, "image/png")},
    )
    assert second_admin.status_code == 201
    both = client.get(
        f"/v1/api/locations/{r2}/photos",
        headers={"Authorization": f"Bearer {tok_admin}"},
    )
    assert both.status_code == 200 and both.json()["total"] == 2

    # Closed report ("collected" / "invalid") rejects new uploads with 409; listing stays 200
    for closed_state in ("collected", "invalid"):
        report_states[r2] = VerifiedReport(tenant_id="yaounde-1", status=closed_state)
        rejected = client.post(
            f"/v1/api/locations/{r2}/photos",
            headers={"Authorization": f"Bearer {tok_citizen}"},
            files={"file": ("late.png", TINY_PNG, "image/png")},
        )
        assert rejected.status_code == 409
        assert rejected.json()["type"].endswith("/report-closed")
        still_listed = client.get(
            f"/v1/api/locations/{r2}/photos",
            headers={"Authorization": f"Bearer {tok_citizen}"},
        )
        assert still_listed.status_code == 200 and still_listed.json()["total"] == 2

    # HttpReportVerifier parses tenant_id and status JSON returned by Feature 18
    http_verifier = HttpReportVerifier("http://locations.local:8001")
    fake_resp = MagicMock()
    fake_resp.status = 200
    fake_resp.read.return_value = json.dumps(
        {"id": str(r1), "tenant_id": "yaounde-1", "status": "open"}
    ).encode("utf-8")
    fake_cm = MagicMock()
    fake_cm.__enter__.return_value = fake_resp
    fake_cm.__exit__.return_value = False
    with patch("app.storage.urlopen", return_value=fake_cm):
        parsed = http_verifier.verify_report(r1, authorization="Bearer tok")
    assert parsed == VerifiedReport(tenant_id="yaounde-1", status="open")
