# Research: Biometric seed derivation for deterministic wallets — lessons for miTch backup/recovery (2026-12-15)

> Source: Haghighatkhah & Mosharraf, "Biometric authentication system for deterministic digital wallets: aiming to reduce the reliance on mnemonic phrases", Multimedia Tools and Applications (2026) 85:800, DOI 10.1007/s11042-026-21960-w. Published 2026-10-08, Shahid Beheshti University. Open access.
> Scope: research note, no implementation claim. Linked from #142.

## TL;DR

The paper replaces 12/24-word mnemonic recovery with a stateless, multi-factor seed derivation: fingerprint descriptors + facial attributes (gender, dominant emotion) + a ≥13-char passphrase + a single BIP-39 word, combined via SHA-256 → Argon2id → HKDF into a 128-bit BIP-39-compatible seed. Reported practical entropy: ~100.3 bits.

**Verdict for miTch:** adopt the standards-based stateless derivation pattern; do **not** adopt raw-biometric hashing. The paper's own numbers confirm that WebAuthn PRF (already on the December roadmap: "Break-Glass mechanics & WebAuthn PRF backup") is the sounder architecture.

## What the paper does

- **Stateless pipeline:** nothing stored on device. Seed is deterministically reconstructed per login from live inputs: salt = SHA-256(passphrase ‖ biometric-hash ‖ "wallet-v1"), then Argon2id(passphrase, salt), then HKDF(argon2id-out, biometric-hash) → 128-bit seed; checksum + last 11 bits → one BIP-39 word as a verification factor.
- **Biometric features:** ORB descriptors from Harris corners on CLAHE/skeletonized fingerprints; DeepFace gender + dominant emotion labels. Composite string hashed with SHA-256; exact hash match required.
- **Evaluation:** fingerprint EER 5.99% (ideal) / 6.57% (augmented); emotion recognition 91.5% (8.5–14% misclassification); FNMR 0 only in a deterministic re-hash consistency test of the same image.

## Transferable ideas (worth keeping)

1. **Argon2id + HKDF for mixing factors into reproducible key material** — aligns with miTch's Web Crypto isolation layers and break-glass backup design. HKDF per RFC 5869 is already the right primitive for blending a passphrase with a second factor.
2. **Derived, non-stored salt with domain separation** ("wallet-v1" style constant): removes stored-salt handling risk and prevents cross-application hash reuse. Cheap to adopt in any miTch KDF path.
3. **Stateless, nothing-on-device principle**: consistent with miTch's no-local-secrets posture; good citation when arguing against encrypted-local-keystore designs (they cite MetaMask's local-storage attack surface).
4. **Per-factor entropy accounting** (Eq. 1–3, biometric entropy = -log2(FMR)): a reusable template for justifying security levels of backup/recovery paths in miTch specs and threat models (ADR-009 tier).

## Anti-patterns to avoid (with the paper's own evidence)

1. **Hashing noisy biometric features and requiring an exact match.** Real-world fingerprint EER ≈ 6.6% and emotion misclassification ≈ 8.5–14%: legitimate users get locked out; the FNMR=0 claim only holds for re-hashing the identical image. Biometrics need fuzzy matching (fuzzy extractors/secure sketches), which the authors defer to future work.
2. **Emotion/gender as "biometric" factors** contribute almost no entropy (~3.9 bits from FMR 0.0657) and are spoofable/stable across sources; the security claim rests almost entirely on the passphrase (~85.4 bits).
3. **No Presentation Attack Detection / liveness** in the prototype — authors flag it as future work. Any biometric path without PAD is unsafe.
4. **GDPR/revocability:** biometrics are non-revocable special-category data under GDPR. Even "hash-only, nothing stored" processing needs a DPIA-grade justification; miTch is GDPR-by-design and should keep biometrics out of the seed path entirely.

## Concrete implication for miTch

- Prefer **WebAuthn PRF extension**: the platform authenticator performs the fuzzy biometric matching in secure hardware and returns deterministic key material to the app. miTch never touches raw biometric data — better for GDPR, unlinkability, and lockout resilience.
- If a break-glass backup mixes passphrase + device factor, reuse the paper's **Argon2id(passphrase, derived salt) → HKDF** shape with miTch-specific domain separation (e.g. "mitch-breakglass-v1").
- Cite this paper in the backup/recovery ADR as the evidence that raw-biometric seed derivation is not production-viable today (EER 6.57%, no PAD, no fuzzy extractor).

## Related work worth mining

Justitia (Uzun et al., ASIA CCS '21) — key derivation from biometric inferences, no template storage; Wen et al. 2025 — post-quantum reusable fuzzy extractors (isogeny-based); Imran et al. 2025 — cancellable fingerprint templates (revocability); Sans et al. 2022 — decentralized Shamir-based mnemonic backup.

## Status

- [ ] Reference in the break-glass / WebAuthn PRF ADR when written
- [ ] Fold salt-derivation + domain-separation pattern into the relevant spec
- Document only; no code or claim in this file. Evidence dates and scope per DOCS_CANON rules apply.
