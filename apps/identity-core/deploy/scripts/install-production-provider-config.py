#!/usr/bin/env python3
"""Install the delegated DII production provider bundle from AWS Secrets Manager.

The secret is a JSON object whose keys are the exact environment variable names
listed in REQUIRED_KEYS. Values are never printed or placed in process arguments.
"""
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse

SECRET_ID = "metadusk/dii/production/provider-config"
REGION = "eu-north-1"
DESTINATION = Path("/etc/metadusk-dii/identity.env")
REQUIRED_KEYS = (
    "NODE_ENV", "PORT", "HOST", "IDENTITY_SELF_HOSTED_NETWORK_MODE",
    "IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK", "IDENTITY_AUTHORITY", "IDENTITY_ISSUER",
    "IDENTITY_TOKEN_AUDIENCES", "IDENTITY_PERSISTENCE", "IDENTITY_AUTO_MIGRATE",
    "IDENTITY_CUSTOMER_TENANT_ID", "IDENTITY_CUSTOMER_PROVIDER_MODULE",
    "IDENTITY_CUSTOMER_METADATA_STORE_MODULE", "IDENTITY_SIGNING_KEY_PROVIDER_MODULE",
    "IDENTITY_SIGNER_URL", "IDENTITY_SIGNER_SHARED_SECRET", "IDENTITY_SIGNING_PUBLIC_KEYS_JSON",
    "IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE", "IDENTITY_OIDC_ISSUER",
    "IDENTITY_OIDC_CLIENT_ID", "IDENTITY_OIDC_CLIENT_SECRET",
    "IDENTITY_OIDC_REDIRECT_URI", "IDENTITY_OIDC_SESSION_ENCRYPTION_KEY",
    "IDENTITY_OIDC_SCOPES",
)
OPTIONAL_KEYS = (
    "IDENTITY_CUSTOMER_METADATA_API_URL", "IDENTITY_CUSTOMER_METADATA_API_TOKEN",
    "IDENTITY_CUSTOMER_METADATA_DATABASE_URL", "IDENTITY_DISTRIBUTED_RATE_LIMITER_URL",
    "IDENTITY_DISTRIBUTED_RATE_LIMITER_TOKEN", "IDENTITY_RATE_LIMIT_POSTGRES_URL",
    "IDENTITY_RATE_LIMIT_TENANT_ID", "IDENTITY_RATE_LIMIT_HMAC_KEY",
    "IDENTITY_RATE_LIMIT_REDIS_URL",
)
PLACEHOLDER = re.compile(r"^(replace|inject|change[-_ ]?me|placeholder|todo)([-_:]|$)", re.I)


def require_https(name, value, origin_only=False):
    parsed = urlparse(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or
            parsed.password or parsed.fragment or PLACEHOLDER.search(parsed.hostname) or
            ".example." in parsed.hostname or
            (origin_only and (parsed.path not in ("", "/") or parsed.query))):
        raise ValueError(name + " must be a real HTTPS " + ("origin" if origin_only else "URL"))


def validate(bundle):
    if not isinstance(bundle, dict):
        raise ValueError("Provider configuration secret must be a JSON object")
    missing = sorted(set(REQUIRED_KEYS) - set(bundle))
    extra = sorted(set(bundle) - set(REQUIRED_KEYS) - set(OPTIONAL_KEYS))
    if missing or extra:
        raise ValueError("Provider configuration has missing or unsupported keys")
    for key in set(REQUIRED_KEYS) | (set(bundle) & set(OPTIONAL_KEYS)):
        value = bundle[key]
        if not isinstance(value, str) or not value or "\n" in value or "\r" in value or "\x00" in value:
            raise ValueError("Provider configuration contains an empty or invalid value")
        if PLACEHOLDER.search(value.strip()):
            raise ValueError("Provider configuration contains a placeholder")
    if bundle["NODE_ENV"] != "production" or bundle["IDENTITY_AUTHORITY"] != "customer":
        raise ValueError("Only the delegated production profile is accepted")
    if bundle["IDENTITY_PERSISTENCE"] != "memory" or bundle["IDENTITY_AUTO_MIGRATE"] != "false":
        raise ValueError("DII production must remain database-free")
    if bundle["PORT"] != "8788" or bundle["IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK"] != "true":
        raise ValueError("DII production port and dependency health checks must remain fixed")
    if bundle["IDENTITY_CUSTOMER_PROVIDER_MODULE"] != "builtin:oidc":
        raise ValueError("The approved launch profile requires customer-owned OIDC")
    metadata_module = bundle["IDENTITY_CUSTOMER_METADATA_STORE_MODULE"]
    if metadata_module not in ("/app/adapters/http-customer-metadata-store.mjs", "builtin:postgres"):
        raise ValueError("Unsupported customer metadata adapter")
    limiter_module = bundle["IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE"]
    if limiter_module not in ("/app/adapters/http-distributed-rate-limiter.mjs", "builtin:redis", "builtin:postgres"):
        raise ValueError("Unsupported account-security rate limiter")
    if bundle["IDENTITY_SIGNING_KEY_PROVIDER_MODULE"] != "builtin:cloudflare-remote":
        raise ValueError("Unsupported DII signing provider")
    if bundle["IDENTITY_SELF_HOSTED_NETWORK_MODE"] != "container" or bundle["HOST"] != "0.0.0.0":
        raise ValueError("DII must bind only inside its private container network")
    if bundle["IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK"] != "true":
        raise ValueError("External provider health checks are mandatory")
    if bundle["IDENTITY_AUTO_MIGRATE"] != "false":
        raise ValueError("Automatic migrations must remain disabled")
    require_https("IDENTITY_ISSUER", bundle["IDENTITY_ISSUER"])
    require_https("IDENTITY_OIDC_ISSUER", bundle["IDENTITY_OIDC_ISSUER"])
    require_https("IDENTITY_OIDC_REDIRECT_URI", bundle["IDENTITY_OIDC_REDIRECT_URI"])
    if metadata_module == "/app/adapters/http-customer-metadata-store.mjs":
        require_https("IDENTITY_CUSTOMER_METADATA_API_URL", bundle.get("IDENTITY_CUSTOMER_METADATA_API_URL", ""), True)
        if len(bundle.get("IDENTITY_CUSTOMER_METADATA_API_TOKEN", "")) < 32:
            raise ValueError("Customer metadata API token is too short")
    elif metadata_module == "builtin:postgres":
        db_url = urlparse(bundle.get("IDENTITY_CUSTOMER_METADATA_DATABASE_URL", ""))
        if (db_url.scheme not in ("postgres", "postgresql") or not db_url.hostname or db_url.path in ("", "/") or
                not db_url.username or not db_url.password or PLACEHOLDER.search(db_url.hostname + db_url.username + db_url.password) or ".example." in db_url.hostname):
            raise ValueError("Customer metadata database URL must be a real PostgreSQL URL with protected credentials")
    if limiter_module == "/app/adapters/http-distributed-rate-limiter.mjs":
        require_https("IDENTITY_DISTRIBUTED_RATE_LIMITER_URL", bundle.get("IDENTITY_DISTRIBUTED_RATE_LIMITER_URL", ""))
        if len(bundle.get("IDENTITY_DISTRIBUTED_RATE_LIMITER_TOKEN", "")) < 32:
            raise ValueError("Distributed rate-limiter token is too short")
    elif limiter_module == "builtin:redis":
        redis_url = urlparse(bundle.get("IDENTITY_RATE_LIMIT_REDIS_URL", ""))
        if redis_url.scheme not in ("redis", "rediss") or not redis_url.hostname:
            raise ValueError("Rate-limit Redis URL must be valid")
        if redis_url.scheme != "rediss" and redis_url.hostname not in ("localhost", "127.0.0.1", "::1"):
            raise ValueError("Remote Redis rate limiting requires TLS")
        if bundle.get("IDENTITY_RATE_LIMIT_TENANT_ID") != bundle["IDENTITY_CUSTOMER_TENANT_ID"]:
            raise ValueError("Rate-limit tenant must match the customer tenant")
        import base64
        try:
            hmac_key = base64.urlsafe_b64decode(bundle.get("IDENTITY_RATE_LIMIT_HMAC_KEY", "") + "=" * (-len(bundle.get("IDENTITY_RATE_LIMIT_HMAC_KEY", "")) % 4))
        except Exception as exc:
            raise ValueError("Rate-limit HMAC key is invalid") from exc
        if len(hmac_key) != 32 or base64.urlsafe_b64encode(hmac_key).decode().rstrip("=") != bundle.get("IDENTITY_RATE_LIMIT_HMAC_KEY"):
            raise ValueError("Rate-limit HMAC key must be canonical base64url for 32 bytes")
    elif limiter_module == "builtin:postgres":
        db_url = urlparse(bundle.get("IDENTITY_RATE_LIMIT_POSTGRES_URL", ""))
        if (db_url.scheme not in ("postgres", "postgresql") or not db_url.hostname or db_url.path in ("", "/") or
                not db_url.username or not db_url.password or PLACEHOLDER.search(db_url.hostname + db_url.username + db_url.password) or ".example." in db_url.hostname):
            raise ValueError("Rate-limit database URL must be a real PostgreSQL URL with protected credentials")
        if bundle.get("IDENTITY_RATE_LIMIT_TENANT_ID") != bundle["IDENTITY_CUSTOMER_TENANT_ID"]:
            raise ValueError("Rate-limit tenant must match the customer tenant")
        import base64
        try:
            hmac_key = base64.urlsafe_b64decode(bundle.get("IDENTITY_RATE_LIMIT_HMAC_KEY", "") + "=" * (-len(bundle.get("IDENTITY_RATE_LIMIT_HMAC_KEY", "")) % 4))
        except Exception as exc:
            raise ValueError("Rate-limit HMAC key is invalid") from exc
        if len(hmac_key) != 32 or base64.urlsafe_b64encode(hmac_key).decode().rstrip("=") != bundle.get("IDENTITY_RATE_LIMIT_HMAC_KEY"):
            raise ValueError("Rate-limit HMAC key must be canonical base64url for 32 bytes")
    require_https("IDENTITY_SIGNER_URL", bundle["IDENTITY_SIGNER_URL"], True)
    issuer = urlparse(bundle["IDENTITY_ISSUER"])
    callback = urlparse(bundle["IDENTITY_OIDC_REDIRECT_URI"])
    if issuer.netloc != "metadusk-identity.metadusk.workers.dev" or issuer.path not in ("", "/") or issuer.query:
        raise ValueError("DII issuer must use the established shared gateway origin")
    if callback.netloc != "metadusk-identity.metadusk.workers.dev" or callback.path != "/auth/oidc/callback":
        raise ValueError("OIDC callback must use the established shared gateway callback path")
    if urlparse(bundle["IDENTITY_SIGNER_URL"]).netloc != "metadusk-dii-signer.metadusk.workers.dev":
        raise ValueError("DII signing must use the dedicated remote signer Worker")
    if "openid" not in bundle["IDENTITY_OIDC_SCOPES"].split():
        raise ValueError("Customer OIDC scopes must include openid")
    if not all(aud.strip() and not PLACEHOLDER.search(aud.strip())
               for aud in bundle["IDENTITY_TOKEN_AUDIENCES"].split(",")):
        raise ValueError("Customer token audiences must be real values")
    if len(bundle["IDENTITY_SIGNER_SHARED_SECRET"]) < 32:
        raise ValueError("Remote signer shared secret is too short")
    if not bundle["IDENTITY_OIDC_CLIENT_ID"] or len(bundle["IDENTITY_OIDC_CLIENT_ID"]) > 256:
        raise ValueError("Customer OIDC client ID is invalid")
    if len(bundle["IDENTITY_OIDC_CLIENT_SECRET"]) < 1:
        raise ValueError("Customer OIDC client secret is missing")
    if not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", bundle["IDENTITY_CUSTOMER_TENANT_ID"]):
        raise ValueError("Customer tenant ID is invalid")
    if not bundle["IDENTITY_TOKEN_AUDIENCES"].strip():
        raise ValueError("At least one customer token audience is required")
    import base64
    try:
        key = base64.urlsafe_b64decode(bundle["IDENTITY_OIDC_SESSION_ENCRYPTION_KEY"] + "=" * (-len(bundle["IDENTITY_OIDC_SESSION_ENCRYPTION_KEY"]) % 4))
    except Exception as exc:
        raise ValueError("OIDC session encryption key is invalid") from exc
    if len(key) != 32 or base64.urlsafe_b64encode(key).decode().rstrip("=") != bundle["IDENTITY_OIDC_SESSION_ENCRYPTION_KEY"]:
        raise ValueError("OIDC session encryption key must be canonical base64url for exactly 32 bytes")
    try:
        public_keys = json.loads(bundle["IDENTITY_SIGNING_PUBLIC_KEYS_JSON"])
    except Exception as exc:
        raise ValueError("Remote signer public-key JSON is invalid") from exc
    if (not isinstance(public_keys, dict) or not isinstance(public_keys.get("activeKid"), str) or
            PLACEHOLDER.search(public_keys["activeKid"]) or
            not isinstance(public_keys.get("keys"), list) or
            not 1 <= len(public_keys["keys"]) <= 12 or
            not any(k.get("kid") == public_keys["activeKid"] for k in public_keys["keys"] if isinstance(k, dict)) or
            any(not isinstance(k, dict) or PLACEHOLDER.search(str(k.get("kid", ""))) or
                not isinstance(k.get("publicJwk"), dict) or
                k["publicJwk"].get("kty") != "OKP" or k["publicJwk"].get("crv") != "Ed25519" or
                PLACEHOLDER.search(str(k["publicJwk"].get("x", ""))) or
                len(str(k["publicJwk"].get("x", ""))) != 43
                for k in public_keys["keys"])):
        raise ValueError("Remote signer public-key set is incomplete or contains placeholders")


def env_quote(value):
    if re.fullmatch(r"[A-Za-z0-9_./:@,+-]+", value):
        return value
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def render_env(bundle):
    return (
        "IDENTITY_RUNTIME_PROFILE=delegated-production\n"
        "IDENTITY_PRODUCTION_RELEASE_APPROVED=false\n"
        "IDENTITY_PRODUCTION_RELEASE_ID=qualification-only\n"
        + "".join(key + "=" + env_quote(bundle[key]) + "\n" for key in REQUIRED_KEYS)
        + "".join(key + "=" + env_quote(bundle[key]) + "\n" for key in OPTIONAL_KEYS if key in bundle)
    )

def main():
    if os.geteuid() != 0:
        raise SystemExit("Run as root; provider configuration was not installed.")
    DESTINATION.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    parent_stat = DESTINATION.parent.stat()
    if parent_stat.st_uid != 0 or stat.S_IMODE(parent_stat.st_mode) & 0o027:
        raise SystemExit("Provider configuration directory ownership or permissions are unsafe.")
    if DESTINATION.is_symlink():
        raise SystemExit("Provider configuration destination must not be a symlink.")
    try:
        result = subprocess.run(
            ["aws", "secretsmanager", "get-secret-value", "--region", REGION,
             "--secret-id", SECRET_ID, "--query", "SecretString", "--output", "text"],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
        bundle = json.loads(result.stdout)
        validate(bundle)
        content = render_env(bundle)
        fd, temp_name = tempfile.mkstemp(prefix=".identity.env.", dir=str(DESTINATION.parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.chown(temp_name, 0, 0)
            os.replace(temp_name, DESTINATION)
            os.chmod(DESTINATION, 0o600)
        finally:
            if os.path.exists(temp_name):
                os.unlink(temp_name)
    except Exception:
        raise SystemExit("Provider configuration installation failed; no secret values were printed.")
    print("DII production provider configuration installed with root-only permissions.")


if __name__ == "__main__":
    main()
