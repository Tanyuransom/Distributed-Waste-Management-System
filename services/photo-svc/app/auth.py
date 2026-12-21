"""Zero-Trust RS256 token verification (ADR-0001)."""

from dataclasses import dataclass
from enum import StrEnum
from functools import lru_cache
from typing import Annotated, Any

import jwt
from fastapi import Depends, Header

from app.config import get_settings
from app.problems import ProblemError

ALGORITHMS = ["RS256"]


class Role(StrEnum):
    CITIZEN = "citizen"
    FIELD_AGENT = "field_agent"
    SUPERVISOR = "supervisor"
    ADMIN = "admin"


@dataclass(frozen=True)
class Principal:
    sub: str
    role: Role
    tenant_id: str

    @property
    def is_admin(self) -> bool:
        return self.role is Role.ADMIN

    def can_delete(self, uploaded_by: str) -> bool:
        return self.is_admin or self.role is Role.SUPERVISOR or self.sub == uploaded_by


def _unauthorized(detail: str) -> ProblemError:
    return ProblemError(
        401,
        "unauthorized",
        "Authentication required",
        detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


class TokenVerifier:
    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        leeway_seconds: int,
        public_key_pem: str | None = None,
        jwks_url: str | None = None,
        jwks_cache_seconds: int = 3600,
    ) -> None:
        self._issuer = issuer
        self._audience = audience
        self._leeway = leeway_seconds
        self._public_key = public_key_pem.replace("\\n", "\n") if public_key_pem else None
        self._jwks = (
            jwt.PyJWKClient(jwks_url, cache_keys=True, lifespan=jwks_cache_seconds)
            if jwks_url and not self._public_key
            else None
        )

    def _signing_key(self, token: str) -> Any:
        if self._public_key:
            return self._public_key
        if self._jwks:
            return self._jwks.get_signing_key_from_jwt(token).key
        raise ProblemError(
            503,
            "auth-not-configured",
            "Token verification is not configured",
            "Set AUTH_JWKS_URL or AUTH_PUBLIC_KEY.",
        )

    def verify(self, token: str) -> Principal:
        try:
            claims = jwt.decode(
                token,
                self._signing_key(token),
                algorithms=ALGORITHMS,
                issuer=self._issuer,
                audience=self._audience,
                leeway=self._leeway,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except jwt.ExpiredSignatureError:
            raise _unauthorized("Invalid or expired authentication token.") from None
        except jwt.PyJWKClientConnectionError:
            raise ProblemError(
                503,
                "auth-unavailable",
                "Auth service unavailable",
                "Signing keys could not be fetched; retry shortly.",
                headers={"Retry-After": "5"},
            ) from None
        except (jwt.PyJWKClientError, jwt.InvalidTokenError):
            raise _unauthorized("Invalid or expired authentication token.") from None

        raw_role = claims.get("role")
        if not isinstance(raw_role, str):
            raise _unauthorized("Invalid or expired authentication token.")
        try:
            role = Role(raw_role)
        except ValueError:
            raise _unauthorized("Invalid or expired authentication token.") from None

        sub, tenant_id = claims.get("sub"), claims.get("tenant_id")
        if not isinstance(sub, str) or not sub.strip():
            raise _unauthorized("Invalid or expired authentication token.")
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise _unauthorized("Invalid or expired authentication token.")
        return Principal(sub=sub, role=role, tenant_id=tenant_id)


@lru_cache
def get_verifier() -> TokenVerifier:
    s = get_settings()
    return TokenVerifier(
        issuer=s.jwt_issuer,
        audience=s.jwt_audience,
        leeway_seconds=s.jwt_leeway_seconds,
        public_key_pem=s.auth_public_key,
        jwks_url=s.auth_jwks_url,
        jwks_cache_seconds=s.jwks_cache_seconds,
    )


def get_principal(
    verifier: Annotated[TokenVerifier, Depends(get_verifier)],
    authorization: Annotated[str | None, Header()] = None,
) -> Principal:
    scheme, _, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise _unauthorized("Send Authorization: Bearer <access token>.")
    return verifier.verify(token.strip())


CurrentUser = Annotated[Principal, Depends(get_principal)]
