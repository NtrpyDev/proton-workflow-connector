from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
from typing import Any
from urllib.parse import urlparse

from mcp.server.auth.provider import AccessToken

logger = logging.getLogger("proton_workflow_connector.auth")

# CDNs and WAFs in front of an issuer commonly block urllib's default User-Agent,
# so JWKS fetches must identify themselves explicitly.
USER_AGENT = "proton-workflow-connector"


class OIDCTokenVerifier:
    def __init__(self, *, issuer_url: str, audience: str, jwks_url: str = "") -> None:
        self.issuer_url = issuer_url.rstrip("/")
        self.audience = audience
        self.jwks_url = jwks_url
        self._jwks_client: Any = None

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            return await asyncio.to_thread(self._verify_token, token)
        except Exception as exc:
            logger.warning("Rejected bearer token: %s: %s", type(exc).__name__, exc)
            return None

    def _verify_token(self, token: str) -> AccessToken:
        import jwt

        if self._jwks_client is None:
            self._jwks_client = jwt.PyJWKClient(
                self.jwks_url or self._discover_jwks_url(), headers={"User-Agent": USER_AGENT}
            )
        signing_key = self._jwks_client.get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "EdDSA"],
            audience=self.audience,
            issuer=self.issuer_url,
            options={"require": ["exp", "iss", "sub"]},
        )
        scopes = _token_scopes(claims)
        client_id = str(claims.get("client_id") or claims.get("azp") or claims["sub"])
        return AccessToken(
            token=token,
            client_id=client_id,
            scopes=scopes,
            expires_at=int(claims["exp"]),
            resource=self.audience,
            subject=str(claims["sub"]),
            claims={"iss": claims.get("iss"), "azp": claims.get("azp")},
        )

    def _discover_jwks_url(self) -> str:
        import httpx

        url = f"{self.issuer_url}/.well-known/openid-configuration"
        response = httpx.get(url, timeout=10.0, headers={"User-Agent": USER_AGENT})
        response.raise_for_status()
        data = response.json()
        jwks_uri = data.get("jwks_uri")
        if not isinstance(jwks_uri, str) or not jwks_uri:
            raise RuntimeError("OIDC discovery response did not include jwks_uri")
        parsed = urlparse(jwks_uri)
        if parsed.hostname not in {"127.0.0.1", "localhost", "::1"} and parsed.scheme != "https":
            raise RuntimeError("OIDC discovery returned a non-HTTPS JWKS URL")
        return jwks_uri


def _token_scopes(claims: dict[str, Any]) -> list[str]:
    value = claims.get("scope", claims.get("scp", []))
    if isinstance(value, str):
        return value.split()
    if isinstance(value, list):
        return [str(item) for item in value]
    return []


class StaticBearerTokenMiddleware:
    """ASGI middleware requiring ``Authorization: Bearer <token>`` on every HTTP request.

    A shared-secret gate for local deployments where OAuth is overkill but other local processes
    (containers on the host network, other users) must not reach the connector. Both sides are
    hashed before a constant-time comparison so neither the content nor the length of the expected
    token leaks through timing. Lifespan events pass through untouched.
    """

    def __init__(self, app: Any, token: str) -> None:
        if not token:
            raise ValueError("StaticBearerTokenMiddleware requires a non-empty token")
        self.app = app
        self._expected_digest = hashlib.sha256(token.encode()).digest()

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] not in ("http", "websocket") or self._authorized(scope):
            await self.app(scope, receive, send)
            return
        logger.warning(
            "Rejected unauthenticated request: %s %s", scope.get("method", scope["type"]), scope.get("path", "")
        )
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        body = json.dumps({"error": "invalid_token", "error_description": "Missing or invalid bearer token"}).encode()
        await send(
            {
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                    (b"www-authenticate", b'Bearer error="invalid_token"'),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    def _authorized(self, scope: dict[str, Any]) -> bool:
        values = [value for name, value in scope.get("headers", []) if name.lower() == b"authorization"]
        if len(values) != 1:
            return False
        scheme, _, credentials = values[0].decode("latin-1").strip().partition(" ")
        if scheme.lower() != "bearer":
            return False
        provided_digest = hashlib.sha256(credentials.strip().encode("latin-1")).digest()
        return hmac.compare_digest(provided_digest, self._expected_digest)
