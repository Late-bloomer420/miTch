# DECISION-008: Issuer-signed age threshold in the public demo

Status: proposed for review, 2026-12-13

## Decision

Use the existing demo ES256 SD-JWT and holder-binding implementation. Add a
separate registered Connect policy for the Boolean threshold. Keep the
existing VCT and the legacy SDK policy to avoid changing downstream local
and pilot integrations. Public clients must explicitly request the new
policy and fail closed against an older Worker, not silently use the legacy
path. This is an assertion by the synthetic issuer, not a ZK derivation
from a government credential. No third-party dependencies change.

## Why this boundary

Hiding numeric age from checkout alone leaves it visible to the verifier.
Issuing a constrained credential removes the value before the presentation
exists. The Wallet picks the fixture selected for this run and requests
no extra claims; the verifier independently enforces the request, checks
the proof and distinguishes signed false from unverified. Separate delivery
business rules (e.g. recipient matching) are not demonstrated here.

Repository paths and checks are in the [Worker README](../../../deploy/cloudflare-worker/README.md#public-boolean-only-age-profile)
and [threat model](../mvp/ADR-009_Threat_Model.md). Publication of the
dedicated Wallet and Worker is a separately verified deployment step.
