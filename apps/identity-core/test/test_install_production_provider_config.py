import base64
import importlib.util
import json
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).parents[1] / "deploy" / "scripts" / "install-production-provider-config.py"
SPEC = importlib.util.spec_from_file_location("dii_provider_config", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def valid_bundle():
    return {
        "NODE_ENV": "production",
        "PORT": "8788",
        "HOST": "0.0.0.0",
        "IDENTITY_SELF_HOSTED_NETWORK_MODE": "container",
        "IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK": "true",
        "IDENTITY_AUTHORITY": "customer",
        "IDENTITY_ISSUER": "https://metadusk-dii-edge.metadusk.workers.dev",
        "IDENTITY_TOKEN_AUDIENCES": "customer-api",
        "IDENTITY_PERSISTENCE": "memory",
        "IDENTITY_AUTO_MIGRATE": "false",
        "IDENTITY_CUSTOMER_TENANT_ID": "customer-tenant-01",
        "IDENTITY_CUSTOMER_PROVIDER_MODULE": "builtin:oidc",
        "IDENTITY_CUSTOMER_METADATA_STORE_MODULE": "/app/adapters/http-customer-metadata-store.mjs",
        "IDENTITY_SIGNING_KEY_PROVIDER_MODULE": "builtin:cloudflare-remote",
        "IDENTITY_SIGNER_URL": "https://metadusk-dii-signer.metadusk.workers.dev",
        "IDENTITY_SIGNER_SHARED_SECRET": "s" * 48,
        "IDENTITY_SIGNING_PUBLIC_KEYS_JSON": json.dumps({
            "activeKid": "signing-key-01",
            "keys": [{"kid": "signing-key-01", "publicJwk": {
                "kty": "OKP", "crv": "Ed25519", "x": "A" * 43
            }}],
        }),
        "IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE": "/app/adapters/http-distributed-rate-limiter.mjs",
        "IDENTITY_CUSTOMER_METADATA_API_URL": "https://metadata.customer-domain.com",
        "IDENTITY_CUSTOMER_METADATA_API_TOKEN": "m" * 48,
        "IDENTITY_DISTRIBUTED_RATE_LIMITER_URL": "https://limits.customer-domain.com/v1/check",
        "IDENTITY_DISTRIBUTED_RATE_LIMITER_TOKEN": "l" * 48,
        "IDENTITY_OIDC_ISSUER": "https://idp.customer-domain.com",
        "IDENTITY_OIDC_CLIENT_ID": "dii-customer-client",
        "IDENTITY_OIDC_CLIENT_SECRET": "c" * 48,
        "IDENTITY_OIDC_REDIRECT_URI": "https://metadusk-dii-edge.metadusk.workers.dev/auth/oidc/callback",
        "IDENTITY_OIDC_SESSION_ENCRYPTION_KEY": base64.urlsafe_b64encode(b"k" * 32).decode().rstrip("="),
        "IDENTITY_OIDC_SCOPES": "openid profile email",
    }


class ProviderConfigInstallerTests(unittest.TestCase):
    def test_accepts_complete_database_free_delegated_provider_bundle(self):
        MODULE.validate(valid_bundle())


    def test_accepts_bundled_customer_postgres_adapters_without_external_service_endpoints(self):
        bundle = valid_bundle()
        bundle["IDENTITY_CUSTOMER_METADATA_STORE_MODULE"] = "builtin:postgres"
        bundle["IDENTITY_CUSTOMER_METADATA_DATABASE_URL"] = "postgresql://dii_runtime:synthetic@customer-db.internal:5432/customer_identity"
        bundle.pop("IDENTITY_CUSTOMER_METADATA_API_URL")
        bundle.pop("IDENTITY_CUSTOMER_METADATA_API_TOKEN")
        bundle["IDENTITY_ACCOUNT_SECURITY_RATE_LIMITER_MODULE"] = "builtin:postgres"
        bundle["IDENTITY_RATE_LIMIT_POSTGRES_URL"] = "postgresql://dii_runtime:synthetic@customer-db.internal:5432/customer_identity"
        bundle["IDENTITY_RATE_LIMIT_TENANT_ID"] = bundle["IDENTITY_CUSTOMER_TENANT_ID"]
        bundle["IDENTITY_RATE_LIMIT_HMAC_KEY"] = base64.urlsafe_b64encode(b"h" * 32).decode().rstrip("=")
        bundle.pop("IDENTITY_DISTRIBUTED_RATE_LIMITER_URL")
        bundle.pop("IDENTITY_DISTRIBUTED_RATE_LIMITER_TOKEN")
        MODULE.validate(bundle)
        rendered = MODULE.render_env(bundle)
        self.assertIn("IDENTITY_CUSTOMER_METADATA_DATABASE_URL=", rendered)
        self.assertIn("IDENTITY_RATE_LIMIT_POSTGRES_URL=", rendered)
        self.assertNotIn("IDENTITY_CUSTOMER_METADATA_API_URL=", rendered)
        self.assertNotIn("IDENTITY_DISTRIBUTED_RATE_LIMITER_URL=", rendered)

    def test_rejects_customer_postgres_adapter_without_database_url(self):
        bundle = valid_bundle()
        bundle["IDENTITY_CUSTOMER_METADATA_STORE_MODULE"] = "builtin:postgres"
        bundle.pop("IDENTITY_CUSTOMER_METADATA_API_URL")
        bundle.pop("IDENTITY_CUSTOMER_METADATA_API_TOKEN")
        with self.assertRaises(ValueError):
            MODULE.validate(bundle)

    def test_rejects_missing_or_unexpected_keys(self):
        bundle = valid_bundle()
        del bundle["IDENTITY_OIDC_CLIENT_SECRET"]
        with self.assertRaises(ValueError):
            MODULE.validate(bundle)
        bundle = valid_bundle()
        bundle["DATABASE_URL"] = "postgresql://must-not-exist"
        with self.assertRaises(ValueError):
            MODULE.validate(bundle)

    def test_rejects_placeholder_credentials_and_customer_endpoints(self):
        bundle = valid_bundle()
        bundle["IDENTITY_CUSTOMER_METADATA_API_URL"] = "https://metadata.example.com"
        with self.assertRaises(ValueError):
            MODULE.validate(bundle)
        bundle = valid_bundle()
        bundle["IDENTITY_OIDC_CLIENT_SECRET"] = "inject-secret"
        with self.assertRaises(ValueError):
            MODULE.validate(bundle)

    def test_rejects_wrong_public_edge_and_signer_hostnames(self):
        bundle = valid_bundle()
        bundle["IDENTITY_ISSUER"] = "https://metadusk-identity.metadusk.workers.dev"
        with self.assertRaises(ValueError):
            MODULE.validate(bundle)
        bundle = valid_bundle()
        bundle["IDENTITY_SIGNER_URL"] = "https://metadusk-dii-edge.metadusk.workers.dev"
        with self.assertRaises(ValueError):
            MODULE.validate(bundle)

    def test_rejects_placeholder_signing_key_set(self):
        bundle = valid_bundle()
        bundle["IDENTITY_SIGNING_PUBLIC_KEYS_JSON"] = json.dumps({
            "activeKid": "replace-me",
            "keys": [{"kid": "replace-me", "publicJwk": {
                "kty": "OKP", "crv": "Ed25519", "x": "A" * 43
            }}],
        })
        with self.assertRaises(ValueError):
            MODULE.validate(bundle)

    def test_installed_environment_pins_delegated_profile_and_release_gate(self):
        rendered = MODULE.render_env(valid_bundle())
        self.assertTrue(rendered.startswith("IDENTITY_RUNTIME_PROFILE=delegated-production\n"))
        self.assertIn("IDENTITY_PRODUCTION_RELEASE_APPROVED=false\n", rendered)
        self.assertIn("IDENTITY_PRODUCTION_RELEASE_ID=qualification-only\n", rendered)
        self.assertIn("IDENTITY_AUTHORITY=customer\n", rendered)
        self.assertNotIn("DATABASE_URL", rendered)

    def test_env_file_serialization_preserves_simple_and_complex_values(self):
        self.assertEqual(MODULE.env_quote("false"), "false")
        self.assertEqual(MODULE.env_quote("customer-api"), "customer-api")
        self.assertEqual(MODULE.env_quote("openid profile email"), "'openid profile email'")
        self.assertEqual(MODULE.env_quote('{"kid":"a"}'), '\'{"kid":"a"}\'')


if __name__ == "__main__":
    unittest.main()
