/**
 * Test-only bundle entry (`dist/test-exports.js`).
 * Never deployed to Cloudflare — `dist/worker.js` exports only `default`.
 */
export { handleWorkerRequest } from './handler';
export {
  ACTIVE_ISSUER_KID,
  AGE_VCT,
  checkStatusIndex,
  issueDemoSdJwtCredential,
  loadIssuerKeysFromSecret,
} from './issuer';
export { DurableObjectAskMIConnectSessionStore, SessionDurableObject } from './session-do';
export { verifySdJwtPresentationWebCrypto } from './webcrypto-sdjwt';
