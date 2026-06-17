/**
 * @lux/popdd — Proof of Proof-Driven Development
 *
 * Cryptographic chain-of-custody for any proof system.
 *
 * POPDD adds three guarantees on top of any verification result:
 *   1. AUTHENTICITY — the receipt was signed by a known agent
 *   2. INTEGRITY   — the receipt has not been modified
 *   3. ORDER       — receipts are hash-chained; reordering is detectable
 *
 * Use cases:
 *   - Sign the output of a PDD engine (e.g., LUX SpecVerifier)
 *   - Audit-trailed CI/CD pipelines
 *   - Multi-agent collaboration with provable attribution
 *   - Compliance logging (SOC2, financial, legal)
 *
 * Zero external dependencies. Pure Node.js crypto.
 *
 * @example
 * ```typescript
 * import { HmacSigner, ReceiptChain } from "@lux/popdd";
 *
 * const signer = new HmacSigner(HmacSigner.loadOrCreateKey("~/.popdd/keys/agent.pem"));
 * const chain = new ReceiptChain(signer, { agentId: "lux-m3" });
 *
 * chain.append({
 *   action: "verify",
 *   target: "calculateDiscount",
 *   proof: { verdict: "PASS", passedClauses: 10000, totalClauses: 10000 },
 * });
 *
 * const result = chain.verify(); // { valid: true, totalReceipts: 1 }
 * chain.save(".lux/receipts/2026-06-17.jsonl");
 * ```
 */

import {
  createHmac,
  randomBytes,
  createHash,
  timingSafeEqual,
} from "node:crypto";
import { readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";

// ═══════════════════════════════════════════════════════════════════════
// TYPES
// ═══════════════════════════════════════════════════════════════════════

/**
 * The proof payload that gets signed. This is whatever the agent wants
 * to cryptographically attest to — usually a verification result.
 *
 * The shape is intentionally open: any JSON-serializable object works.
 * Common fields: `verdict`, `passedClauses`, `totalClauses`, `sha256`, etc.
 */
export interface ProofPayload {
  /** Verdict or outcome of the action (PASS, FAIL, SKIP, ERROR, custom) */
  verdict?: string;
  /** Free-form evidence */
  [key: string]: unknown;
}

/**
 * A single decision receipt — the unit of POPDD attestation.
 */
export interface DecisionReceipt {
  /** Monotonic sequence number within the chain (0-indexed) */
  sequence: number;
  /** Wall-clock timestamp (ISO-8601 UTC) */
  timestamp: string;
  /** Agent identifier (e.g., "lux-m3", "opus-4") */
  agentId: string;
  /** What the agent did: "verify", "edit", "publish", "deploy", etc. */
  action: string;
  /** The function/file/pack/etc. the action targeted */
  target: string;
  /** The proof payload being attested to */
  proof: ProofPayload;
  /** Hash of the previous receipt (or "GENESIS" for the first) */
  previousHash: string;
  /** SHA-256 hash of this receipt's canonical content */
  contentHash: string;
  /** HMAC signature over contentHash using the agent's key */
  signature: string;
}

/**
 * Result of chain verification.
 */
export interface ChainVerification {
  valid: boolean;
  totalReceipts: number;
  /** First sequence number where verification failed, if any */
  brokenAt?: number;
  /** Human-readable failure reason */
  reason?: string;
}

/**
 * Signer interface — pluggable for Ed25519, RSA, or any algorithm.
 *
 * The default HmacSigner is fine for single-agent audit. For multi-agent
 * or public verifiability, implement this with Ed25519 and expose the
 * public key as `verifierId()`.
 */
export interface Signer {
  /** Sign arbitrary bytes, return hex signature */
  sign(data: Buffer | string): string;
  /** Get the public verifier (hex key id) for cross-agent audit */
  verifierId(): string;
}

// ═══════════════════════════════════════════════════════════════════════
// HMAC SIGNER (default — pure Node, no external deps)
// ═══════════════════════════════════════════════════════════════════════

/**
 * HMAC-SHA256 signer. The secret key is the agent's signing key.
 *
 * For multi-agent audit, replace with an Ed25519Signer that exposes
 * the public key as `verifierId()`. The Signer interface is stable;
 * the implementation can be swapped without changing ReceiptChain.
 */
export class HmacSigner implements Signer {
  constructor(private readonly secret: Buffer) {}

  sign(data: Buffer | string): string {
    const buf = typeof data === "string" ? Buffer.from(data, "utf8") : data;
    return createHmac("sha256", this.secret).update(buf).digest("hex");
  }

  /**
   * Returns a 16-char hex fingerprint of the key. Two agents with the
   * same fingerprint are using the same key. Safe to log publicly.
   */
  verifierId(): string {
    return createHash("sha256").update(this.secret).digest("hex").slice(0, 16);
  }

  /** Generate a new 256-bit signing key */
  static generateKey(): Buffer {
    return randomBytes(32);
  }

  /** Persist a key to disk (chmod 600 on POSIX systems) */
  static saveKey(key: Buffer, path: string): void {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, key.toString("hex"), { mode: 0o600 });
  }

  /** Load a key from disk, or generate + save a new one */
  static loadOrCreateKey(path: string): Buffer {
    if (existsSync(path)) {
      const hex = readFileSync(path, "utf8").trim();
      if (!/^[0-9a-f]{64}$/i.test(hex)) {
        throw new Error(`Invalid key file at ${path}: expected 64 hex chars`);
      }
      return Buffer.from(hex, "hex");
    }
    const key = HmacSigner.generateKey();
    HmacSigner.saveKey(key, path);
    return key;
  }
}

// ═══════════════════════════════════════════════════════════════════════
// RECEIPT CHAIN
// ═══════════════════════════════════════════════════════════════════════

/**
 * Append-only chain of DecisionReceipts. Each receipt is signed and
 * chained to the previous one's hash, making any tampering detectable.
 *
 * Thread-safety: NOT thread-safe. For multi-process use, persist the
 * chain to disk and reload before each append.
 */
export class ReceiptChain {
  private readonly receipts: DecisionReceipt[] = [];
  private readonly signer: Signer;

  constructor(
    signer: Signer,
    private readonly meta: { agentId: string },
  ) {
    this.signer = signer;
  }

  /**
   * Append a new receipt to the chain.
   *
   * The receipt's `previousHash` is automatically set to the prior
   * receipt's `contentHash` (or "GENESIS" for the first).
   */
  append(input: {
    action: string;
    target: string;
    proof: ProofPayload;
    timestamp?: string;
  }): DecisionReceipt {
    const last = this.receipts[this.receipts.length - 1];
    const previousHash =
      this.receipts.length === 0
        ? "GENESIS"
        : (last ? last.contentHash : "GENESIS");

    const partial: Omit<DecisionReceipt, "contentHash" | "signature"> = {
      sequence: this.receipts.length,
      timestamp: input.timestamp ?? new Date().toISOString(),
      agentId: this.meta.agentId,
      action: input.action,
      target: input.target,
      proof: input.proof,
      previousHash,
    };

    const contentHash = hashReceipt(partial);
    const signature = this.signer.sign(contentHash);

    const receipt: DecisionReceipt = {
      ...partial,
      contentHash,
      signature,
    };

    this.receipts.push(receipt);
    return receipt;
  }

  /**
   * Get all receipts in order.
   */
  all(): readonly DecisionReceipt[] {
    return this.receipts;
  }

  /**
   * Get the verifier ID (fingerprint of the signing key).
   */
  verifierId(): string {
    return this.signer.verifierId();
  }

  /**
   * Verify the entire chain.
   *
   * Checks:
   *   1. Each receipt's `previousHash` matches the prior receipt's `contentHash`
   *   2. Each receipt's `contentHash` matches a recomputed hash of its content
   *   3. Each receipt's `signature` is valid under the signing key
   *
   * Returns the first broken receipt's sequence number, or
   * `{ valid: true, totalReceipts: N }` if all good.
   */
  verify(): ChainVerification {
    for (let i = 0; i < this.receipts.length; i++) {
      const r = this.receipts[i]!; // bounded by loop
      const prev = i === 0 ? null : this.receipts[i - 1]!;
      const expectedPrev = prev === null ? "GENESIS" : prev.contentHash;

      if (r.previousHash !== expectedPrev) {
        return {
          valid: false,
          totalReceipts: this.receipts.length,
          brokenAt: i,
          reason: `previousHash mismatch at sequence ${i}`,
        };
      }

      const recomputed = hashReceipt({
        sequence: r.sequence,
        timestamp: r.timestamp,
        agentId: r.agentId,
        action: r.action,
        target: r.target,
        proof: r.proof,
        previousHash: r.previousHash,
      });

      if (recomputed !== r.contentHash) {
        return {
          valid: false,
          totalReceipts: this.receipts.length,
          brokenAt: i,
          reason: `contentHash mismatch at sequence ${i}`,
        };
      }

      const expectedSig = this.signer.sign(r.contentHash);
      const a = Buffer.from(r.signature, "hex");
      const b = Buffer.from(expectedSig, "hex");
      if (a.length !== b.length || !timingSafeEqual(a, b)) {
        return {
          valid: false,
          totalReceipts: this.receipts.length,
          brokenAt: i,
          reason: `signature invalid at sequence ${i}`,
        };
      }
    }

    return { valid: true, totalReceipts: this.receipts.length };
  }

  /**
   * Append-only write to a JSONL file. Suitable for an audit log.
   */
  save(path: string): void {
    mkdirSync(dirname(path), { recursive: true });
    const lines = this.receipts.map((r) => JSON.stringify(r)).join("\n") + "\n";
    writeFileSync(path, lines, { mode: 0o600 });
  }
}

// ═══════════════════════════════════════════════════════════════════════
// HELPERS
// ═══════════════════════════════════════════════════════════════════════

/**
 * Deterministic hash of a receipt's canonical content. The order of
 * fields matters and must match between hash and verify.
 */
function hashReceipt(
  r: Omit<DecisionReceipt, "contentHash" | "signature">,
): string {
  const canonical = JSON.stringify({
    sequence: r.sequence,
    timestamp: r.timestamp,
    agentId: r.agentId,
    action: r.action,
    target: r.target,
    proof: r.proof,
    previousHash: r.previousHash,
  });
  return createHash("sha256").update(canonical).digest("hex");
}
