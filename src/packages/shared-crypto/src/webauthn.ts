/**
 * webauthn.ts  —  @askmi/shared-crypto
 *
 * Ersetzt die Software-ECDSA-Simulation durch echte
 * navigator.credentials (FIDO2/WebAuthn) API-Aufrufe.
 *
 * Architektur-Invarianten:
 *   - decisionId ist die WebAuthn-Challenge → bindet Biometrie an genau
 *     eine Policy-Entscheidung (nicht wiederverwendbar)
 *   - Kein Server-Roundtrip für die Challenge (lokal generiert)
 *   - userVerification: 'required' → erzwingt PIN/Biometrie auf Gerät
 *   - Fallback: wenn navigator.credentials nicht verfügbar (Node/Test),
 *     wird eine Software-Signatur genutzt. Als Presence-Proof gilt sie nur,
 *     solange kein Passkey registriert ist
 *
 * Produktionshinweis:
 *   - rpId muss dem echten Hostname entsprechen (keine localhost-Probleme)
 *   - Passkey wird im Browser-Authenticator gespeichert (Plattform-Key)
 *   - Für native Apps: WebAuthn durch FIDO2 SDK ersetzen
 */

import { canonicalStringify } from './hashing.js';
import { ASKMI_STORAGE_KEYS } from '@askmi/shared-types';
import {
  bytesToBase64url,
  identityChallenge,
  isUsableP256Jwk,
  spkiToP256Jwk,
  type IdentityAssertion,
} from './webauthn-assertion.js';

// ── Typen ────────────────────────────────────────────────────────────────────

export interface PasskeyRegistration {
  credentialId: string; // base64url-encoded credential ID
  publicKeyJwk: JsonWebKey | null; // Nur wenn exportierbar
  rpId: string;
  registeredAt: string;
}

export interface PresenceProof {
  signature: string; // base64-encoded assertion signature
  credentialId: string; // Welcher Passkey wurde verwendet
  challenge: string; // Echo des decisionId (Anti-Replay)
  authenticatorData: string; // base64 authenticatorData vom Gerät
  verifiedAt: string;
  method: 'webauthn' | 'software-fallback';
}

// ── Passkey-Storage (IndexedDB — persistiert, kein PII, nur Metadaten) ──────────────

const PASSKEY_DB_NAME = ASKMI_STORAGE_KEYS.passkeyDb;
const PASSKEY_STORE_NAME = 'passkeys';
const PASSKEY_STORAGE_KEY = ASKMI_STORAGE_KEYS.passkeyRegistration;
const IDENTITY_KEY_STORAGE_KEY = ASKMI_STORAGE_KEYS.identityKeyRegistration;

function getPasskeyDB(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      reject(new Error('IndexedDB not available'));
      return;
    }
    const request = indexedDB.open(PASSKEY_DB_NAME, 1);
    request.onupgradeneeded = (event) => {
      const db = (event.target as IDBOpenDBRequest).result;
      if (!db.objectStoreNames.contains(PASSKEY_STORE_NAME)) {
        db.createObjectStore(PASSKEY_STORE_NAME);
      }
    };
    request.onsuccess = (event) => resolve((event.target as IDBOpenDBRequest).result);
    request.onerror = (event) => reject((event.target as IDBOpenDBRequest).error);
  });
}

async function savePasskeyMeta(meta: PasskeyRegistration): Promise<void> {
  try {
    const db = await getPasskeyDB();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(PASSKEY_STORE_NAME, 'readwrite');
      const store = tx.objectStore(PASSKEY_STORE_NAME);
      const request = store.put(JSON.stringify(meta), PASSKEY_STORAGE_KEY);
      request.onsuccess = () => resolve();
      request.onerror = () => reject(request.error);
    });
  } catch (err) {
    throw new Error(
      `Failed to persist passkey metadata: ${(err as Error)?.message ?? String(err)}`
    );
  }
}

/**
 * Without IndexedDB (Node) nothing can be registered. A database that cannot be opened is
 * unknown, not empty: callers must not treat this device as unregistered.
 */
function nullWithoutIndexedDb(error: unknown): null {
  if (typeof indexedDB === 'undefined') return null;
  throw error;
}

async function loadPasskeyMeta(): Promise<PasskeyRegistration | null> {
  try {
    const db = await getPasskeyDB();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(PASSKEY_STORE_NAME, 'readonly');
      const store = tx.objectStore(PASSKEY_STORE_NAME);
      const request = store.get(PASSKEY_STORAGE_KEY);
      request.onsuccess = () => {
        const raw = request.result;
        resolve(raw ? JSON.parse(raw) : null);
      };
      request.onerror = () => reject(request.error);
    });
  } catch (error) {
    return nullWithoutIndexedDb(error);
  }
}

async function saveIdentityKeyMeta(meta: PasskeyRegistration): Promise<void> {
  try {
    const db = await getPasskeyDB();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(PASSKEY_STORE_NAME, 'readwrite');
      const store = tx.objectStore(PASSKEY_STORE_NAME);
      const request = store.put(JSON.stringify(meta), IDENTITY_KEY_STORAGE_KEY);
      request.onsuccess = () => resolve();
      request.onerror = () => reject(request.error);
    });
  } catch (err) {
    throw new Error(
      `Failed to persist identity-key metadata: ${(err as Error)?.message ?? String(err)}`
    );
  }
}

async function loadIdentityKeyMeta(): Promise<PasskeyRegistration | null> {
  try {
    const db = await getPasskeyDB();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(PASSKEY_STORE_NAME, 'readonly');
      const store = tx.objectStore(PASSKEY_STORE_NAME);
      const request = store.get(IDENTITY_KEY_STORAGE_KEY);
      request.onsuccess = () => {
        const raw = request.result;
        resolve(raw ? JSON.parse(raw) : null);
      };
      request.onerror = () => reject(request.error);
    });
  } catch (error) {
    return nullWithoutIndexedDb(error);
  }
}

// ── Hilfsfunktionen ──────────────────────────────────────────────────────────

function base64urlToBuffer(base64url: string): ArrayBuffer {
  const base64 = base64url.replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(base64);
  return new Uint8Array([...binary].map((c) => c.charCodeAt(0))).buffer;
}

function bufferToBase64(buffer: ArrayBuffer): string {
  return btoa(String.fromCharCode(...new Uint8Array(buffer)));
}

function bufferToBase64url(buffer: ArrayBuffer): string {
  return bufferToBase64(buffer).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

/** Prüft ob echter WebAuthn verfügbar ist */
function isWebAuthnAvailable(): boolean {
  return (
    typeof navigator !== 'undefined' &&
    typeof navigator.credentials !== 'undefined' &&
    typeof navigator.credentials.get === 'function' &&
    typeof PublicKeyCredential !== 'undefined'
  );
}

// ── Software-Fallback (Test / Node / ältere Browser) ────────────────────────

/**
 * Wird nur verwendet wenn navigator.credentials nicht verfügbar. Für Presence-Proofs darf
 * außerdem kein Passkey registriert sein.
 * Erzeugt eine deterministisch signierte Attestation über WebCrypto.
 * KEIN echter Presence-Proof — nur für Demo/Test-Environments.
 */
class SoftwareFallback {
  private static keyPair: CryptoKeyPair | null = null;

  /** Signatures of two identities must not come from the same key. */
  static forgetKey(): void {
    this.keyPair = null;
  }

  static async getOrCreateKey(): Promise<CryptoKeyPair> {
    if (!this.keyPair) {
      this.keyPair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
        'sign',
        'verify',
      ]);
    }
    return this.keyPair;
  }

  static async sign(decisionId: string): Promise<PresenceProof> {
    console.warn('[WebAuthn] ⚠️  Using SOFTWARE FALLBACK — not a real presence proof.');
    const keys = await this.getOrCreateKey();
    const payload = new TextEncoder().encode(
      canonicalStringify({
        challenge: decisionId,
        timestamp: Date.now(),
        origin: typeof location !== 'undefined' ? location.origin : 'AskMI-wallet',
      })
    );
    const sig = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      keys.privateKey,
      payload
    );
    return {
      signature: bufferToBase64(sig),
      credentialId: 'software-fallback',
      challenge: decisionId,
      authenticatorData: '',
      verifiedAt: new Date().toISOString(),
      method: 'software-fallback',
    };
  }
}

// ── WebAuthnService ──────────────────────────────────────────────────────────

export class WebAuthnService {
  /**
   * Registriert den primären Identity-Key für das Wallet.
   * Dieser Key ist hardware-gebunden und dient als Root-of-Trust.
   *
   * An authenticator keeps one resident credential per RP ID and user handle, and
   * the RP ID is a hostname without port. Two wallets on the same host must pass
   * different `userId` values, or registering one replaces the other's credential.
   */
  static async registerIdentityKey(
    rpId: string = typeof location !== 'undefined' ? location.hostname : 'localhost',
    userId: string = 'AskMI-identity-key-v1'
  ): Promise<PasskeyRegistration> {
    if (!isWebAuthnAvailable()) {
      return this.registerPasskey('AskMI-identity-key', rpId);
    }

    const userIdBuffer = new TextEncoder().encode(userId).buffer;

    const createOptions: PublicKeyCredentialCreationOptions = {
      rp: { name: 'AskMI Identity', id: rpId },
      user: { id: userIdBuffer, name: userId, displayName: 'AskMI Identity Key' },
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 }, // ES256
        { type: 'public-key', alg: -257 }, // RS256 fallback
      ],
      authenticatorSelection: {
        authenticatorAttachment: 'platform',
        userVerification: 'required',
        residentKey: 'required',
      },
      attestation: 'none',
      challenge: crypto.getRandomValues(new Uint8Array(32)).buffer,
    };

    const credential = (await navigator.credentials.create({
      publicKey: createOptions,
    })) as PublicKeyCredential;
    const credentialId = bufferToBase64url(credential.rawId);

    // Keep the real P-256 public key so identity signatures can be verified later
    // (verifyIdentityAssertion). RS256 or a missing key → null: signatures from this
    // passkey stay unverifiable and callers must treat them as such.
    let publicKeyJwk: JsonWebKey | null = null;
    const response = credential.response as AuthenticatorAttestationResponse;
    const algorithm =
      typeof response.getPublicKeyAlgorithm === 'function' ? response.getPublicKeyAlgorithm() : -7;
    if (algorithm === -7 && typeof response.getPublicKey === 'function') {
      const spki = response.getPublicKey();
      if (spki) publicKeyJwk = await spkiToP256Jwk(spki);
    }

    const registration: PasskeyRegistration = {
      credentialId,
      publicKeyJwk,
      rpId,
      registeredAt: new Date().toISOString(),
    };

    await saveIdentityKeyMeta(registration);
    return registration;
  }

  /**
   * Signiert Daten mit dem hardware-gebundenen Identity-Key.
   */
  static async signWithIdentityKey(data: string): Promise<string> {
    const meta = await loadIdentityKeyMeta();
    if (!meta || meta.credentialId === 'software-fallback') {
      // Fail-closed: a software signature must NEVER stand in for the
      // hardware-bound identity key when WebAuthn is available. Only Node/test/
      // legacy environments (no navigator.credentials) may use the fallback.
      if (isWebAuthnAvailable()) {
        throw new Error(
          'IDENTITY_KEY_NOT_REGISTERED: refusing software fallback while WebAuthn is available — register the hardware identity key first.'
        );
      }
      const proof = await SoftwareFallback.sign(data);
      return proof.signature;
    }

    // Wir nutzen die Daten als Challenge für eine Assertion
    // WebAuthn Challenges sind limitiert (meist 32-64 bytes),
    // daher hashen wir die Daten wenn sie zu lang sind.
    const dataBuffer = new TextEncoder().encode(data);
    const challenge =
      dataBuffer.length > 64 ? await crypto.subtle.digest('SHA-256', dataBuffer) : dataBuffer;

    const getOptions: PublicKeyCredentialRequestOptions = {
      rpId: meta.rpId,
      challenge,
      allowCredentials: [{ type: 'public-key', id: base64urlToBuffer(meta.credentialId) }],
      userVerification: 'required',
    };

    const assertion = (await navigator.credentials.get({
      publicKey: getOptions,
    })) as PublicKeyCredential;
    const response = assertion.response as AuthenticatorAssertionResponse;

    return bufferToBase64(response.signature);
  }

  /**
   * Sign `data` with the hardware identity key and return everything needed to
   * verify it: authenticatorData, clientDataJSON and the DER signature. The
   * challenge is always SHA-256(data). Never falls back to a software key: without
   * a registered passkey (or without WebAuthn) it throws IDENTITY_KEY_NOT_REGISTERED.
   */
  static async signWithIdentityKeyAssertion(data: string): Promise<IdentityAssertion> {
    const meta = await loadIdentityKeyMeta();
    if (!meta || meta.credentialId === 'software-fallback' || !isWebAuthnAvailable()) {
      throw new Error(
        'IDENTITY_KEY_NOT_REGISTERED: no hardware identity key — register the passkey first.'
      );
    }

    const getOptions: PublicKeyCredentialRequestOptions = {
      rpId: meta.rpId,
      challenge: await identityChallenge(data),
      allowCredentials: [{ type: 'public-key', id: base64urlToBuffer(meta.credentialId) }],
      userVerification: 'required',
    };
    const credential = (await navigator.credentials.get({
      publicKey: getOptions,
    })) as PublicKeyCredential | null;
    if (!credential) throw new Error('IDENTITY_ASSERTION_CANCELLED: no assertion returned.');
    const response = credential.response as AuthenticatorAssertionResponse;

    return {
      version: 1,
      credentialId: bytesToBase64url(credential.rawId),
      rpId: meta.rpId,
      authenticatorData: bytesToBase64url(response.authenticatorData),
      clientDataJSON: bytesToBase64url(response.clientDataJSON),
      signature: bytesToBase64url(response.signature),
    };
  }

  /**
   * Public key of the registered hardware identity key, or null when there is none
   * or it was registered before real keys were stored (legacy placeholder).
   */
  static async getIdentityPublicKeyJwk(): Promise<JsonWebKey | null> {
    const meta = await loadIdentityKeyMeta();
    if (!meta || meta.credentialId === 'software-fallback') return null;
    return isUsableP256Jwk(meta.publicKeyJwk) ? meta.publicKeyJwk : null;
  }

  /**
   * What a verifier on this device needs: the registered rpId (to check assertions
   * against — never the rpId written inside the assertion) and the stored public
   * key (null for legacy placeholder registrations). Null without a hardware key.
   */
  static async getIdentityVerificationKey(): Promise<{
    rpId: string;
    publicKeyJwk: JsonWebKey | null;
  } | null> {
    const meta = await loadIdentityKeyMeta();
    if (!meta || meta.credentialId === 'software-fallback') return null;
    return {
      rpId: meta.rpId,
      publicKeyJwk: isUsableP256Jwk(meta.publicKeyJwk) ? meta.publicKeyJwk : null,
    };
  }

  /**
   * Prüft ob der Identity-Key registriert ist.
   */
  static async isIdentityRegistered(): Promise<boolean> {
    const meta = await loadIdentityKeyMeta();
    return meta !== null && meta.credentialId !== 'software-fallback';
  }

  /**
   * Registriert einen Passkey für dieses Gerät.
   * Wird beim ersten Wallet-Start aufgerufen (einmalig pro Gerät).
   *
   * rpId: Muss zum Hostname passen.
   *   - localhost → 'localhost'
   *   - AskMI.app → 'AskMI.app'
   */
  static async registerPasskey(
    userId: string = 'AskMI-wallet-user',
    rpId: string = typeof location !== 'undefined' ? location.hostname : 'localhost'
  ): Promise<PasskeyRegistration> {
    if (!isWebAuthnAvailable()) {
      console.warn('[WebAuthn] navigator.credentials not available. Skipping registration.');
      return {
        credentialId: 'software-fallback',
        publicKeyJwk: null,
        rpId,
        registeredAt: new Date().toISOString(),
      };
    }

    const userIdBuffer = new TextEncoder().encode(userId).buffer;

    const createOptions: PublicKeyCredentialCreationOptions = {
      rp: {
        name: 'AskMI Personal Trust Hub',
        id: rpId,
      },
      user: {
        id: userIdBuffer,
        name: userId,
        displayName: 'AskMI Wallet',
      },
      // Wir bevorzugen ES256 (ECDSA P-256), Fallback RS256
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 }, // ES256
        { type: 'public-key', alg: -257 }, // RS256
      ],
      // Nur Plattform-Authenticator (Fingerprint, FaceID, Windows Hello)
      // → kein USB-Key erforderlich
      authenticatorSelection: {
        authenticatorAttachment: 'platform',
        userVerification: 'required', // Biometrie erzwingen
        residentKey: 'required', // Passkey (discoverable credential)
      },
      attestation: 'none', // Kein Server-Attestation (privacy-preserving)
      timeout: 60_000,
      challenge: crypto.getRandomValues(new Uint8Array(32)).buffer,
    };

    let credential: PublicKeyCredential;
    try {
      credential = (await navigator.credentials.create({
        publicKey: createOptions,
      })) as PublicKeyCredential;
    } catch (err) {
      if ((err as Error).name === 'NotAllowedError') {
        throw new Error('WEBAUTHN_CANCELLED: User cancelled passkey registration.');
      }
      throw new Error(`WEBAUTHN_REGISTRATION_FAILED: ${(err as Error).message}`);
    }

    const credentialId = bufferToBase64url(credential.rawId);

    const registration: PasskeyRegistration = {
      credentialId,
      publicKeyJwk: null, // Browser gibt Public Key nicht direkt raus (privacy)
      rpId,
      registeredAt: new Date().toISOString(),
    };

    await savePasskeyMeta(registration);
    console.log(`[WebAuthn] ✅ Passkey registered: ${credentialId.substring(0, 16)}...`);

    return registration;
  }

  /**
   * Führt eine WebAuthn-Assertion durch.
   * Die decisionId wird als Challenge verwendet → bindet Biometrie
   * kryptographisch an genau diese Policy-Entscheidung.
   *
   * @param decisionId - UUID aus dem DecisionCapsule
   * @returns PresenceProof mit Signatur und Metadaten
   */
  static async provePresence(decisionId: string): Promise<string> {
    const proof = await this.provePresenceDetailed(decisionId);
    // Backward-compatible: gibt base64-string zurück wie bisher
    return proof.signature;
  }

  /**
   * Wie provePresence(), gibt aber das vollständige PresenceProof-Objekt zurück.
   * Verwende diese Variante wenn du authenticatorData etc. brauchst.
   */
  static async provePresenceDetailed(
    decisionId: string,
    timeoutMinutes: number = 0
  ): Promise<PresenceProof> {
    // Only the passkey registered for this wallet counts. The authenticator may still hold
    // passkeys of an identity that was reset, and an open request would accept those too.
    const registeredIds = [await loadIdentityKeyMeta(), await loadPasskeyMeta()].flatMap((meta) =>
      meta && meta.credentialId !== 'software-fallback' ? [meta.credentialId] : []
    );
    if (!isWebAuthnAvailable()) {
      // WebAuthn can be switched off after the enrollment. That must not open the wallet.
      if (registeredIds.length > 0) {
        throw new Error('WEBAUTHN_UNAVAILABLE: this browser cannot use the registered passkey.');
      }
      return SoftwareFallback.sign(decisionId);
    }
    if (registeredIds.length === 0) {
      throw new Error('WEBAUTHN_NOT_REGISTERED: no passkey is registered for this wallet.');
    }
    const isRegisteredId = (id: string) => registeredIds.includes(id);

    // Check Cache if timeout is configured
    if (timeoutMinutes > 0) {
      const cachedSessionRaw = sessionStorage.getItem(ASKMI_STORAGE_KEYS.webauthnSession);
      if (cachedSessionRaw) {
        try {
          const cachedSession = JSON.parse(cachedSessionRaw);
          const ageMinutes = (Date.now() - cachedSession.timestamp) / (1000 * 60);
          if (!isRegisteredId(cachedSession.credentialId)) {
            sessionStorage.removeItem(ASKMI_STORAGE_KEYS.webauthnSession);
          } else if (ageMinutes <= timeoutMinutes) {
            console.log(
              `[WebAuthn] ⚡ Using cached biometric session (age: ${ageMinutes.toFixed(1)}m / ${timeoutMinutes}m limit)`
            );
            return {
              signature: cachedSession.signature,
              credentialId: cachedSession.credentialId,
              challenge: decisionId, // Update challenge to match current request context
              authenticatorData: cachedSession.authenticatorData,
              verifiedAt: cachedSession.verifiedAt,
              method: 'webauthn',
            };
          } else {
            console.log(
              `[WebAuthn] 🕰️ Cached session expired (${ageMinutes.toFixed(1)}m > ${timeoutMinutes}m). Asking again.`
            );
            sessionStorage.removeItem(ASKMI_STORAGE_KEYS.webauthnSession);
          }
        } catch (_e) {
          // invalid cache
          sessionStorage.removeItem(ASKMI_STORAGE_KEYS.webauthnSession);
        }
      }
    }

    // Challenge = decisionId → bindet Biometrie direkt an die Policy (T-24)
    // Wir hashen die Challenge nicht mehr, damit der Verifier das Binding prüfen kann
    const challengeBytes = new TextEncoder().encode(decisionId);

    const rpId = location.hostname;
    const allowCredentials: PublicKeyCredentialDescriptor[] = registeredIds.map((id) => ({
      type: 'public-key',
      id: base64urlToBuffer(id),
    }));

    const getOptions: PublicKeyCredentialRequestOptions = {
      rpId,
      challenge: challengeBytes,
      allowCredentials,
      userVerification: 'required', // Biometrie/PIN erzwingen
      timeout: 60_000,
    };

    let assertion: PublicKeyCredential;
    try {
      assertion = (await navigator.credentials.get({
        publicKey: getOptions,
      })) as PublicKeyCredential;
    } catch (err) {
      const errName = (err as Error).name;

      if (errName === 'NotAllowedError') {
        throw new Error('WEBAUTHN_CANCELLED: User cancelled biometric verification.');
      }
      if (errName === 'SecurityError') {
        throw new Error('WEBAUTHN_SECURITY_ERROR: rpId mismatch or insecure context.');
      }
      if (errName === 'InvalidStateError' || errName === 'NotSupportedError') {
        // Kann dieses Gerät den registrierten Passkey nicht selbst nutzen, fragen wir noch
        // einmal OHNE Einschränkung (allowCredentials: []), damit das OS den QR-Code-Dialog
        // für ein anderes Gerät anbietet. Akzeptiert wird nur der registrierte Passkey.
        console.warn(
          '[WebAuthn] Local passkey failed or not supported. Falling back to cross-device (QR) flow...'
        );
        try {
          const proof = await this.provePresenceCrossDeviceFallback(
            decisionId,
            rpId,
            challengeBytes
          );
          if (!isRegisteredId(proof.credentialId)) throw new Error('unregistered passkey');
          return proof;
        } catch (fallbackErr) {
          console.error('[WebAuthn] Cross-device fallback also failed:', fallbackErr);
          throw new Error(
            'WEBAUTHN_CROSS_DEVICE_FAILED: Could not authenticate via cross-device flow.'
          );
        }
      }

      // Fail-closed: when WebAuthn is available, an assertion failure must NOT
      // silently degrade to a software signature — an induced error would
      // otherwise bypass the hardware-bound key. Surface the error instead.
      console.error('[WebAuthn] Assertion failed (fail-closed, not downgrading):', err);
      throw new Error(
        `WEBAUTHN_ASSERTION_FAILED: ${(err as Error)?.message ?? 'unknown error'}`
      );
    }

    if (!isRegisteredId(bufferToBase64url(assertion.rawId))) {
      throw new Error('WEBAUTHN_UNREGISTERED_CREDENTIAL: this passkey does not belong to the wallet.');
    }
    const response = assertion.response as AuthenticatorAssertionResponse;

    const proof: PresenceProof = {
      signature: bufferToBase64(response.signature),
      credentialId: bufferToBase64url(assertion.rawId),
      challenge: decisionId, // Original (nicht gehashed)
      authenticatorData: bufferToBase64(response.authenticatorData),
      verifiedAt: new Date().toISOString(),
      method: 'webauthn',
    };

    // Save to session cache
    if (timeoutMinutes > 0) {
      sessionStorage.setItem(
        ASKMI_STORAGE_KEYS.webauthnSession,
        JSON.stringify({
          ...proof,
          timestamp: Date.now(),
        })
      );
    }

    console.log(`[WebAuthn] ✅ Presence proven for decision: ${decisionId.substring(0, 8)}...`);
    return proof;
  }

  /**
   * Fallback for Cross-Device Flow (e.g. scanning QR code with iPad)
   * Omits allowCredentials so the OS prompts for any available authenticator.
   * The caller must check that the returned credentialId is registered.
   */
  static async provePresenceCrossDeviceFallback(
    decisionId: string,
    rpId: string,
    challengeBytes: BufferSource
  ): Promise<PresenceProof> {
    const getOptions: PublicKeyCredentialRequestOptions = {
      rpId,
      challenge: challengeBytes,
      allowCredentials: [], // Crucial: empty array allows cross-device / any passkey
      userVerification: 'required',
      timeout: 60_000,
    };

    const assertion = (await navigator.credentials.get({
      publicKey: getOptions,
    })) as PublicKeyCredential;
    const response = assertion.response as AuthenticatorAssertionResponse;

    const proof: PresenceProof = {
      signature: bufferToBase64(response.signature),
      credentialId: bufferToBase64url(assertion.rawId),
      challenge: decisionId,
      authenticatorData: bufferToBase64(response.authenticatorData),
      verifiedAt: new Date().toISOString(),
      method: 'webauthn',
    };

    console.log(
      `[WebAuthn] ✅ Cross-Device Presence proven for decision: ${decisionId.substring(0, 8)}...`
    );
    return proof;
  }

  /**
   * Prüft ob auf diesem Gerät bereits ein Passkey registriert ist.
   */
  static async isRegistered(): Promise<boolean> {
    const meta = await loadPasskeyMeta();
    return meta !== null && meta.credentialId !== 'software-fallback';
  }

  /**
   * Prüft ob WebAuthn auf diesem Gerät verfügbar ist
   * (Browser-Support + Plattform-Authenticator).
   */
  static async isAvailable(): Promise<boolean> {
    if (!isWebAuthnAvailable()) return false;
    try {
      return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
    } catch {
      return false;
    }
  }

  /**
   * @deprecated Not a real presence verifier. This method never performed
   * cryptographic verification and has been retired to fail-closed. Use
   * `@askmi/webauthn-verifier` (WebAuthnNativeVerifier) for real WebAuthn
   * presence/assertion verification.
   */
  static async verifyPresence(_decisionId: string, _attestation: string): Promise<boolean> {
    throw new Error(
      'WebAuthnService.verifyPresence is a retired non-cryptographic stub and must not be used. ' +
        'Use @askmi/webauthn-verifier (WebAuthnNativeVerifier) for real presence verification.',
    );
  }

  /**
   * Löscht gespeicherte Passkey-Metadaten (z.B. bei Wallet-Reset).
   * Der Passkey selbst bleibt im OS-Authenticator — der Nutzer muss
   * ihn dort manuell löschen.
   */
  static async clearRegistration(): Promise<void> {
    SoftwareFallback.forgetKey();
    try {
      const db = await getPasskeyDB();
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(PASSKEY_STORE_NAME, 'readwrite');
        const store = tx.objectStore(PASSKEY_STORE_NAME);
        store.delete(PASSKEY_STORAGE_KEY);
        store.delete(IDENTITY_KEY_STORAGE_KEY);
        // A successful request can still be rolled back, only the transaction is final.
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
        tx.onabort = () => reject(tx.error);
      });
    } catch (error) {
      nullWithoutIndexedDb(error);
    }
  }
}
