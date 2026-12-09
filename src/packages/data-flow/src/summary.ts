import type { DataFlowTransaction } from './types';
import { countIdentityEvidence } from './identity-evidence';

/**
 * Plain-language summary of what AskMI did for the user in a transaction.
 * Derived purely from existing DataFlowTransaction fields — no speculation.
 */
export interface TransactionSummary {
  /** Individual summary points (each a self-contained statement) */
  points: string[];
}

/**
 * Generate a plain-language summary of a transaction's privacy properties.
 *
 * All statements are derived from auditable data already in DataFlowTransaction.
 * No speculation, no risk scoring — just facts the user can verify.
 */
export function summarizeTransaction(txn: DataFlowTransaction): TransactionSummary {
  const points: string[] = [];

  // 1. ZKP usage — predicate proofs instead of raw disclosure
  if (txn.usedZKP && txn.provenClaims.length > 0) {
    if (txn.provenClaims.length === 1) {
      points.push(`${txn.provenClaims[0]} bewiesen statt offengelegt`);
    } else {
      points.push(`${txn.provenClaims.length} Eigenschaften bewiesen statt offengelegt`);
    }
  }

  // 2. Claims withheld — what was blocked
  if (txn.claimsWithheld !== null && txn.claimsWithheld.length > 0) {
    if (txn.claimsWithheld.length === 1) {
      points.push(`${txn.claimsWithheld[0]} zurückgehalten`);
    } else {
      points.push(`${txn.claimsWithheld.length} Claims zurückgehalten`);
    }
  }

  // 3. Crypto-shredding status
  if (txn.lifecycle.fullyShredded) {
    if (txn.lifecycle.shreddingLatencyMs !== null) {
      const seconds = (txn.lifecycle.shreddingLatencyMs / 1000).toFixed(1);
      points.push(`Daten vergessen nach ${seconds}s`);
    } else {
      points.push('Daten vergessen');
    }
  } else if (txn.lifecycle.keysCreated > 0) {
    const open = txn.lifecycle.keysCreated - txn.lifecycle.keysDestroyed;
    points.push(`${open} Schlüssel noch aktiv`);
  }

  // 4. Minimal disclosure — nothing shared beyond proofs
  if (txn.claimsShared.length === 0 && txn.provenClaims.length > 0) {
    points.push('Keine Rohdaten geteilt');
  }

  // #245: heuristic guesses and unmarked (pre-#245) entries are counted and worded
  // separately from explicitly marked accesses.
  const evidence = countIdentityEvidence(txn.identityAccesses);
  const heuristicAccesses = evidence.heuristic;
  const unverifiedAccesses = evidence.unverified;
  const observedAccesses = txn.identityAccessCount - heuristicAccesses - unverifiedAccesses;
  if (observedAccesses > 0) {
    points.push(
      observedAccesses === 1
        ? '1 Identifier-Zugriff sichtbar gemacht'
        : `${observedAccesses} Identifier-Zugriffe sichtbar gemacht`
    );
  }
  if (heuristicAccesses > 0) {
    points.push(
      heuristicAccesses === 1
        ? '1 Identifier-Zugriff vermutet (Heuristik)'
        : `${heuristicAccesses} Identifier-Zugriffe vermutet (Heuristik)`
    );
  }
  if (unverifiedAccesses > 0) {
    points.push(
      unverifiedAccesses === 1
        ? '1 Identifier-Zugriff ohne Herkunftsangabe (nicht verifiziert)'
        : `${unverifiedAccesses} Identifier-Zugriffe ohne Herkunftsangabe (nicht verifiziert)`
    );
  }

  // Single-use credential (Proof-Randomization U-12) — factual, no multi-show claim.
  if (txn.singleUseCredential) {
    points.push('Einmal-Credential verwendet (nicht wiederverwendbar)');
  }

  return { points };
}
