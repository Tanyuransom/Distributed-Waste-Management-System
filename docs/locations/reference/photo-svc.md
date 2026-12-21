# Photo Attachment Service (Feature 19)

**Service:** `services/photo-svc/` · **Owner (1st IMP):** Tanyu Ransom Tuwa (`@Tanyuransom`) · **Status:** draft

> **In plain English:** When a resident or municipal field worker reports an uncollected pile of trash, a clear photo helps city dispatchers verify how severe the dump is and send the right collection truck without wasting a trip. `photo-svc` is the dedicated photo vault for those waste reports — it checks that every uploaded file is a genuine image (not a disguised script or virus), stores photos outside the main map database so city maps stay fast, and ensures each municipality can only view or manage photos belonging to its own district.

## Purpose

`photo-svc` stores and manages photographic evidence attached to waste-location reports under Objective 1, matching the Feature 19 design and guide specification (`PR #294`). Citizens and field agents upload waste photos for a specific report (`report_id`) to managed S3-compatible object storage without bloating PostgreSQL, while authorised callers list or delete attachments scoped strictly to their municipality (`tenant_id`).

## Where it fits

```mermaid
flowchart LR
  Client["Citizen / Field App"] --> Gateway["API Gateway"]
  Gateway --> PhotoSvc["photo-svc (FastAPI)"]
  PhotoSvc --> Locations["locations (Feature 18 Report Verification)"]
  PhotoSvc --> S3[("Managed S3 / MinIO Bucket")]
```

- **Inbound:** Receives authenticated HTTP requests (`Authorization: Bearer <access_token>`) routed via the API Gateway (`services/gateway/`).
- **Outbound:** Validates `report_id` against Feature 18 (`LOCATIONS_SERVICE_URL` when configured), writes and deletes binary image objects in S3-compatible storage (`S3ObjectStore`), and verifies RS256 signing keys against `AUTH_JWKS_URL` or `AUTH_PUBLIC_KEY`.

## API

<swagger-ui src="../../api/photo-svc.yaml"/>

### Endpoint summary

| Method | Endpoint | Purpose | Success |
|---|---|---|---|
| `GET` | `/healthz` | Service liveness and S3 storage connectivity check | `200 OK` |
| `POST` | `/v1/api/locations/{report_id}/photos` | Upload a photo for a waste report | `201 Created` |
| `GET` | `/v1/api/locations/{report_id}/photos` | List photos associated with a waste report | `200 OK` |
| `DELETE` | `/v1/api/photos/{photo_id}` | Delete a photo attachment | `204 No Content` |

### Contract notes

- **Report-linked operations (fail-closed in production):** Every upload and list call binds attachments to `{report_id}` (`UUID`). Cross-service database access is never used; report checks go through `ReportVerifier` over HTTP when `LOCATIONS_SERVICE_URL` is configured. When `STORAGE_BACKEND=s3` (the production default) and `LOCATIONS_SERVICE_URL` is unset, `photo-svc` fails closed with `503 report-verification-not-configured` unless `REPORT_VERIFICATION=off` is explicitly set for isolated testing.
- **Response privacy:** Public responses return `{ photo_id, report_id, mime_type, file_size, uploaded_at }` (and `{ items, total }` on list) without exposing internal S3 `object_key`s or storage credentials.
- **Binary signature & image structure validation:** Beyond checking magic bytes (`\xff\xd8\xff`, `\x89PNG\r\n\x1a\n`, `RIFF....WEBP`), the service parses JPEG frame/scan markers (`SOF`/`SOS`/`EOI`), PNG `IHDR`/`IDAT`/`IEND` CRCs, and WebP `VP8`/`VP8L`/`VP8X` chunk headers up to 5 MB (`5,242,880` bytes) and `MAX_PHOTOS_PER_REPORT` (default `10`), rejecting HTML/script polyglots, spoofed `Content-Type` headers, and unsafe client filenames.
- **District isolation & bounded tracing:** Cross-district lookups or uploads return `404` rather than `403` so another tenant's data is never disclosed. Incoming `X-Request-Id` headers are sanitised to `1..128` safe ASCII characters (`[A-Za-z0-9._:-]`) or replaced with a server-generated ID, and echoed on every response and Problem payload.

## Data model

`photo-svc` never queries `locations` database tables directly. Each stored attachment maintains:

- **Internal S3 object key:** `tenants/<tenant_id>/photos/<photo_id>.<ext>` (collision-free, server-generated, never returned to clients).
- **Attachment metadata (`PhotoRecord`):** `photo_id` (UUID v4), `report_id` (UUID), `tenant_id`, `uploaded_by` (`sub` claim), `mime_type`, `file_size`, `object_key`, `status` (`stored` | `processing` | `ready` | `rejected`), and `uploaded_at` (ISO 8601 UTC timestamp).

## Configuration

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `STORAGE_BACKEND` | no | `s3` | `s3` for S3/MinIO or `memory` for isolated unit tests |
| `S3_BUCKET` | no | `dwms-photos` | Target S3 bucket for photo objects |
| `S3_ENDPOINT_URL` | no | `None` | Custom endpoint for MinIO or S3-compatible storage |
| `S3_REGION` | no | `us-east-1` | AWS/S3 region name |
| `S3_ACCESS_KEY_ID` | conditional | `None` | Access key when not using IAM instance roles |
| `S3_SECRET_ACCESS_KEY` | conditional | `None` | Secret key paired with `S3_ACCESS_KEY_ID` |
| `PHOTO_MAX_BYTES` | no | `5242880` | Maximum allowed upload size in bytes (5 MB) |
| `MAX_PHOTOS_PER_REPORT` | no | `10` | Maximum photo attachments allowed per `report_id` |
| `REPORT_VERIFICATION` | no | `auto` | `auto` (required on `s3`, `off` on `memory` unless URL is set), `required`, or `off` |
| `LOCATIONS_SERVICE_URL` | conditional | `None` | Base URL of Feature 18 (`services/locations/`) for HTTP `report_id` verification |
| `LOCATIONS_REPORT_PATH` | no | `/reports/{report_id}` | Path template appended to `LOCATIONS_SERVICE_URL` for report lookup |
| `LOCATIONS_TIMEOUT_SECONDS` | no | `3.0` | Timeout in seconds for Feature 18 report verification |
| `AUTH_JWKS_URL` | conditional | `None` | Auth service JWKS endpoint for RS256 verification |
| `AUTH_PUBLIC_KEY` | conditional | `None` | Static RS256 public key PEM for local development and tests |
| `JWT_ISSUER` | no | `dwms-auth-service` | Expected `iss` claim |
| `JWT_AUDIENCE` | no | `dwms-microservices` | Expected `aud` claim |

## Errors

All error responses use RFC 9457 Problem Details (`application/problem+json`) and include `request_id`.

| Code (`type` slug) | HTTP status | When |
|---|---|---|
| `empty-file` | `400` | Uploaded file contains `0` bytes |
| `unauthorized` | `401` | Missing, expired, or invalid `RS256` bearer token |
| `forbidden` | `403` | Authenticated user attempts to delete another user's photo without `supervisor`/`admin` role |
| `not-found` / `report-not-found` | `404` | `photo_id` or `report_id` does not exist or belongs to another `tenant_id` |
| `photo-limit-exceeded` | `409` | Report already has `MAX_PHOTOS_PER_REPORT` attachments |
| `payload-too-large` | `413` | File size exceeds `PHOTO_MAX_BYTES` (5 MB) |
| `unsupported-media-type` | `415` | File magic bytes or image container/header structure are not valid JPEG, PNG, or WebP |
| `validation-error` | `422` | Malformed UUID in path or invalid multipart/query parameters |
| `storage-unavailable` / `report-service-unavailable` / `report-verification-not-configured` | `503` | Object storage, JWKS signing keys, or Feature 18 verification is unconfigured/unreachable |
| `report-service-timeout` | `504` | Feature 18 HTTP report verification timed out |

## Run and test locally

1. **Purpose:** Install `photo-svc` in a virtual environment, run the unit/security test suite, and start the service locally.
2. **Before you start:** Python 3.11+ installed.
3. **Steps:**

```bash
cd services/photo-svc
python -m pip install -e ".[dev]"
pytest -q
```

To run the HTTP server locally with the in-memory storage backend and a test RS256 public key:

```bash
STORAGE_BACKEND=memory AUTH_PUBLIC_KEY="<YOUR_TEST_RS256_PUBLIC_KEY_PEM>" \
  uvicorn app.main:app --host 127.0.0.1 --port 8005
```

4. **Verify:** Open `http://127.0.0.1:8005/healthz` and confirm `{"status":"ok","storage":"ok"}`.
5. **Troubleshoot:** If requests return `503 auth-not-configured`, set either `AUTH_JWKS_URL` or `AUTH_PUBLIC_KEY`.

## Related

- Feature 19 Documentation & Design Proposal (`19/DOC`, `@glenyxx`): GitHub Pull Request `#294`.
- Feature 19 Module Claim: GitHub Discussion `#260` (1st IMP) and `#292` (2nd IMP).
- Feature 19 Contract & Security Tests (`19/TEST`): GitHub Pull Request `#344`.
