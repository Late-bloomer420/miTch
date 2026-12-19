# ADR-014 — Payload-minimizing verifier decision receipt

**Status:** Proposed for the isolated Edge MVP, not approved for production.  
**Date:** 2026-12-19.

## Context and decision

The Connect Edge Worker already verifies its configured SD-JWT presentation profile
from an OID4VP-style `direct_post` request. Reuse its policy and one-shot session
boundary, rather than introduce another proof-verification route. The feature is
opt-in; existing demo and Wallet responses do not change by default. This is
not general OpenID4VP conformance or a Docker delivery.

The opt-in direct response exposes only `verified`, `receipt_hash` and the compact
JWS carrying the two fields. `verified: true` means the configured verifier accepted
the presentation and its application policy for this attempt; it is not legal
compliance, third-party issuer endorsement, or evidence that data was deleted.
`receipt_hash` is derived from fresh randomness, not a proof, credential, holder,
session, or transaction record. Use a reserved receipt type and a dedicated
verifier signing key pinned out of band by the recipient. The key must not also
serve as the issuer key. JWS uses the existing runtime/Web Crypto primitives and
the standard ES256 format; there is no new external crypto dependency.

No raw presentation or signed receipt is written to app storage or deliberately
logged. The proof is held in ordinary request memory for parsing and verification;
dropping references is not deterministic RAM zeroization. Existing short-lived
request/replay state and sanitized result metadata remain, so the verifier is
stateless **with respect to proof payloads**, not completely stateless. The receipt
is returned only in the presentation POST response, not in the polling endpoint;
a cross-device submitter can be the Wallet, so merchant retrieval is not part of
this MVP. There is no receipt retry if a successful response is lost. No recipient, transaction
or timestamp is attested by this minimal receipt; do not use it as standalone
checkout authorization or as proof of when a transaction took place.

## Merchant retrieval extension (isolated sandbox only)

The original Edge MVP above is the direct-response profile. The merchant-owned
profile reuses Connect session creation and the existing Wallet submission and
status routes. At creation the merchant's authenticated server is bound to the
session; the token is not given to the Wallet. Only the separate server-only
receipt read returns the signed receipt, to that owner, within the session's
lifetime. Retry reads return the same receipt and never re-run verification.

In this profile the application necessarily retains the merchant label and the
minimal signed receipt in the same short-lived session row. Raw proof and
credential values and bearer secrets are not stored in that row. The public
status poll still returns the sanitized decision without a receipt. The server
SDK pins and verifies the verifier's signing key, and treats a session without the
binding marker as a failure. CORS is not the ownership control. Merchant key and
receipt-key distribution and rotation, browser/phone runs, platform logging and
physical deletion/backup evidence remain separate gates.

## Alternatives and follow-up

A hash of the raw presentation could turn the receipt into a correlation handle;
do not include it. A fully stateless endpoint would give up the existing one-shot
boundary; keep the small existing session state instead. A separate durable outbox could
support longer-lived delivery or recovery, but is deliberately not included. Independent hosting/log/trace and backup inspection,
live compatibility, signer rotation and any external conformity assessment are
separate acceptance steps.

References: [OpenID4VP 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html),
[JWS RFC 7515](https://www.rfc-editor.org/rfc/rfc7515.html), [threat-model entry](ADR-009_Threat_Model.md#opt-in-verification-decision-receipt).
