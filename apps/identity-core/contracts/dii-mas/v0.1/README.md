# DII–MAS contract snapshot v0.1

**Status:** Draft contract snapshot for local validation only; not an approved runtime API.

- Source repository: `Iamgetty/Metadusk-Authentication-System`
- Source commit: `4a39079e70ba391d5972a708e3e6fd6c3e2b2226`
- Source schema path: `api/contracts/dii-mas/v0.1/messages.schema.json`
- Source Git blob SHA: `2712c4102e2e54a75edf805489ae6947c6d01ae1`
- Snapshot path: `apps/identity-core/contracts/dii-mas/v0.1/messages.schema.json`

This file is an exact, pinned copy of the MAS-owned JSON Schema. The source commit and Git blob SHA are verified in tests. Update the snapshot only through a reviewed contract change; do not silently edit the local schema or infer transport details from it.

The schema defines message payloads only. It does not approve HTTP/RPC routes, service authentication, message signatures, replay protection, issuer values, token profiles, or deployment endpoints. The MAS-to-DII trusted service channel remains a blocker for runtime use.

The local validator implements only the JSON Schema keywords used by this pinned document. It reads this schema as its single source of message shape and rejects unsupported schema keywords so future contract evolution cannot silently bypass validation.
