# @askmi/connect

**Status:** active — used by the verifier-demo backend

## What it is

AskMI Connect: a verifier-side session flow (create session, wallet hand-off, complete with a presentation) with named policies, an in-memory session store, an Express router and a browser hand-off helper.

## Entry point and main exports

- Entry: `src/index.ts`; Express router at `@askmi/connect/express`
- Exports: `createAskMIConnect`, `InMemoryAskMIConnectSessionStore`, `ageLiquorStorePolicy`, `lookupPolicy`, types `AskMIConnect*`

## Used by

verifier-demo backend

## Depends on

`@askmi/oid4vp`, `@askmi/shared-types`

## Limits and open points

- The only session store that ships in the package is in-memory (`InMemoryAskMIConnectSessionStore`).

## Not for

Persistent multi-instance session handling.

## Reference

Facts checked against `b2e5c61`. Code-level entries in [`docs/reference/capabilities.yaml`](../../../docs/reference/capabilities.yaml):

- none yet

## Merchant receipt adapter (Edge sandbox)

Use `@askmi/connect/merchant` **only on the merchant's server**, with a trusted
HTTPS Worker origin, a sandbox merchant token from secret configuration, and a
pinned P-256 receipt verification key and key ID. The browser only gets the
Wallet handoff URL. Do not return or log the SDK configuration, put merchant
credentials into the QR, or use a signing key advertised by a receipt itself.

```ts
import { createMerchantReceiptClient } from '@askmi/connect/merchant';

const merchant = createMerchantReceiptClient({
  baseUrl: verifierOrigin,
  token: sandboxMerchantToken,
  receiptKey: pinnedVerifierPublicKey,
  receiptKeyId: pinnedVerifierKeyId,
});
const { sessionId, walletUrl } = await merchant.createSession();
// Store sessionId with your checkout server-side. Only walletUrl goes to the UI.
const outcome = await merchant.getReceipt(sessionId);
if (outcome.status === 'ready') {
  // The SDK verified the decision signature using the configured public key.
  // The receipt is not a compliance or deletion certificate.
}
```

The adapter reuses Connect session creation and rejects a response that does not
confirm merchant binding. Only the authenticated receipt endpoint returns the
signed receipt. Poll at a bounded interval while pending, stop on a terminal
outcome or expiry, and retry transport errors only within the session's lifetime.
It does not retry POST session creation automatically. No default browser or
unbound Wallet route is changed. See the [Edge Worker](../../../deploy/cloudflare-worker/README.md)
for configuration and the ADR for scope.
