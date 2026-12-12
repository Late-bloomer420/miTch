# @askmi/webauthn-verifier

**Status:** unused — listed by integration-tests, no import found

## What it is

WebAuthn verification: hardware-backed key verification, counter replay protection, challenge lifecycle, origin binding, step-up auth.

## Entry point and main exports

- Entry: `src/index.ts`
- Exports: `WebAuthnNativeVerifier`, step-up auth helpers, types

## Used by

No import found in `src/` outside this package (integration-tests lists it in package.json).

## Depends on

none

## Limits and open points

- The wallet uses `WebAuthnService` from `@askmi/shared-crypto`, not this package.

## Not for

Assuming the wallet's passkey flow runs through it.

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- none yet
