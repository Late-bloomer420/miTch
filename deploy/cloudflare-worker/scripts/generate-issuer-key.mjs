/* global crypto, process */
/**
 * Generates an ECDSA P-256 private JWK using WebCrypto and writes it ONLY to stdout.
 * Usage:
 *   node deploy/cloudflare-worker/scripts/generate-issuer-key.mjs | npx wrangler secret put ISSUER_PRIVATE_JWK
 */
const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
  'sign',
  'verify',
]);
const raw = await crypto.subtle.exportKey('jwk', pair.privateKey);
const minimalPrivateJwk = {
  kty: raw.kty,
  crv: raw.crv,
  x: raw.x,
  y: raw.y,
  d: raw.d,
};
process.stdout.write(JSON.stringify(minimalPrivateJwk));
