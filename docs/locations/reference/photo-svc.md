# Photo Attachment Service (Feature 19)

**Service:** `services/photo-svc/` · **Owner (1st IMP):** Tanyu Ransom Tuwa (`@Tanyuransom`) · **Status:** draft

## Purpose

`photo-svc` stores and manages photographic evidence attached to waste-location reports under Objective 1. Citizens and field agents upload waste photos to S3-compatible object storage without bloating PostgreSQL, while district operators and downstream services inspect attachment metadata scoped strictly to their municipality (`tenant_id`).

## Where it fits

```mermaid
flowchart LR
  Client["Citizen / Field App"] --> Gateway["API Gateway"]
  Gateway --> PhotoSvc["photo-svc (FastAPI)"]
  PhotoSvc --> S3[("S3 / MinIO Bucket")]
  Gateway --> Locations["locations (Feature 18)"]
```

- **Inbound:** Receives authenticated HTTP requests (`Authorization: Bearer <JWT>`) from the API Gateway (`services/gateway/`).
- **Outbound:** Writes and deletes binary image objects in S3-compatible storage (`S3ObjectStore`) and verifies RS256 signing keys against the Auth JWKS endpoint (`AUTH_JWKS_URL`) or a configured PEM (`AUTH_PUBLIC_KEY`).

## API

<swagger-ui src="../../api/photo-svc.yaml"/>

### Contract notes

- **Photo-first & report-linked uploads:** `POST /photos` accepts `file` plus an optional `report_id` UUID. Offline-first clients upload the image first to receive a photo `id`, then include `photo_ids` when submitting the waste report to `services/locations/`.
- **Magic-byte validation:** The service inspects file signatures (`\xff\xd8\xff` for JPEG, `\x89PNG\r\n\x1a\n` for PNG, `RIFF....WEBP` for WebP) and ignores spoofed `Content-Type` headers or client extensions.
- **District isolation:** Lookups across another district (`tenant_id`) return `404` rather than `403` to avoid leaking resource existence across tenants.

## Data model

`photo-svc` never queries `locations` database tables directly. Each stored attachment owns:

- **S3 object key:** `tenants/<tenant_id>/photos/<photo_id>.<ext>` (collision-free, immune to path traversal).
- **Attachment metadata (`PhotoRecord`):** `id` (UUID v4), `report_id` (nullable UUID), `tenant_id`, `uploaded_by` (`sub` claim), `content_type`, `size_bytes`, `object_key`, `status` (`stored` | `processing` | `ready` | `rejected`), and `created_at` (UTC timestamp).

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
| `AUTH_JWKS_URL` | conditional | `None` | Auth service JWKS endpoint for RS256 verification |
| `AUTH_PUBLIC_KEY` | conditional | `None` | Static RS256 public key PEM for local development and tests |
| `JWT_ISSUER` | no | `dwms-auth-service` | Expected `iss` claim |
| `JWT_AUDIENCE` | no | `dwms-microservices` | Expected `aud` claim |

## Errors

All error responses use RFC 9457 Problem Details (`application/problem+json`).

| Code (`type` slug) | HTTP status | When |
|---|---|---|
| `empty-file` | `400` | Uploaded file contains `0` bytes |
| `unauthorized` | `401` | Missing, expired, or invalid `RS256` bearer token |
| `forbidden` | `403` | Authenticated user attempts to delete another user's photo without `supervisor`/`admin` role |
| `not-found` | `404` | `photo_id` does not exist or belongs to another `tenant_id` |
| `payload-too-large` | `413` | File size exceeds `PHOTO_MAX_BYTES` (5 MB) |
| `unsupported-media-type` | `415` | File magic bytes are not JPEG, PNG, or WebP |
| `validation-error` | `422` | Malformed UUID in path/query/form fields |
| `storage-unavailable` | `503` | Object storage or JWKS signing keys cannot be reached |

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

## Limits and known gaps

Work is split between the two Feature 19 implementers (see GitHub Discussion `#260` and `#292`):

- **Included in this 1st IMP deliverable:** OpenAPI 3.1 contract (`docs/api/photo-svc.yaml`), `services/photo-svc/` skeleton (`Dockerfile`, `/healthz`, `S3ObjectStore` + `InMemoryObjectStore`), Zero-Trust RS256 auth & district isolation, magic-byte signature validation, 5 MB limit, and upload/list/get/delete endpoints.
- **Owned by 2nd IMP (`@ivan-14-dev`):** HTTP `report_id` verification against `services/locations/`, EXIF/GPS stripping and thumbnail generation, expiring presigned download URLs (`GET /photos/{photo_id}/url`), and root Docker Compose / `.env.example` wiring.

## Related

- Feature 19 Module Claim: GitHub Discussion `#260` (1st IMP) and `#292` (2nd IMP).
- Feature 19 Documentation PR (`19/DOC`): GitHub Pull Request `#294`.
- Feature 19 Contract & Security Tests (`19/TEST`): GitHub Pull Request `#344`.
