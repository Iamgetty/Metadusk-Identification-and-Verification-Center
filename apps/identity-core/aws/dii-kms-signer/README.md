# DII production KMS signer API

Dedicated API Gateway + Lambda bridge for the DII Cloudflare signer. The Lambda reads only the DII KMS keys supplied at deployment, validates Ed25519 key type, enabled state, and DII tenant/namespace/purpose tags, and signs compact EdDSA JWT inputs with AWS KMS. Every produced signature is independently verified in-process against the KMS public key before it is returned.

## Deploy

Build with AWS SAM from this directory so the pinned AWS SDK v3 dependencies are bundled:

```sh
sam build --template-file template.yaml
sam deploy --guided --template-file .aws-sam/build/template.yaml
```

Set `ActiveKeyId` to the pre-provisioned DII active key and `NextKeyId` to the pre-provisioned DII next key. The template creates a dedicated 64-character bearer token in Secrets Manager. Copy that token into the dedicated `metadusk-dii-signer` Worker secret binding `DII_KMS_SIGNER_AUTHORIZATION`; set `DII_KMS_SIGNER_URL` to the output endpoint. Never bind either value to an MTS Worker.

## API

Authenticated GET `/internal/signing/v1/health`, GET `/internal/signing/v1/keys`, and POST `/internal/signing/v1/sign`. The API has no database, no shared proxy, no MTS routes, and no key-generation or rotation operations.


The repository deployment workflow runs this stack from `main` when this signer directory changes, using the dedicated `dii-production-release` environment and DII-only AWS OIDC role.

Deployment note: the dedicated stack is recreated cleanly after a failed initial CloudFormation create; the deployment role includes the Secrets Manager password-generation permission required by the template.

The DII deployment role also grants GetRolePolicy only on the dedicated signer execution role so CloudFormation can resolve its role ARN.

The dedicated deployment role now permits API Gateway tagging operations only under the regional API Gateway /tags resource path.

The DII deployment role grants API Gateway stage tagging only for APIs under this dedicated regional signer stack.
