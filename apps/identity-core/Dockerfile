FROM node:24-bookworm-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f

ENV NODE_ENV=staging \
    PORT=8788 \
    HOST=0.0.0.0 \
    IDENTITY_PERSISTENCE=memory \
    IDENTITY_SELF_HOSTED_NETWORK_MODE=container \
    IDENTITY_SELF_HOSTED_REQUIRE_HEALTHCHECK=true

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund

COPY src ./src
COPY scripts ./scripts
COPY adapters ./adapters

USER node
EXPOSE 8788

# scripts/start-runtime.sh runs scripts/self-hosted-preflight.mjs for the normal self-hosted profile and then exec node src/index.mjs.

HEALTHCHECK --interval=30s --timeout=6s --start-period=15s --retries=3 \
  CMD ["node", "scripts/verify-self-hosted-health.mjs"]

ENTRYPOINT ["sh", "scripts/start-runtime.sh"]
