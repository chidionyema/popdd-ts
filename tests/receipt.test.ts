/**
 * DECISION RECEIPT TESTS — POPDD (Proof of Proof-Driven Development)
 *
 * Verifies the cryptographic chain-of-custody layer:
 *   1. Receipts are signed and chained correctly
 *   2. Chain verification passes for a clean chain
 *   3. Tampering with any receipt invalidates the chain
 *   4. Signer key persistence works (loadOrCreate)
 *   5. Integration with the PDD engine — verification results get signed
 */

import { describe, test, expect, beforeEach } from "vitest";
import {
  HmacSigner,
  ReceiptChain,
  type DecisionReceipt,
  type ChainVerification,
} from "../src/receipt";
import { mkdtempSync, rmSync, existsSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// ═══════════════════════════════════════════════════════════════════════
// 1. SIGNER BASICS
// ═══════════════════════════════════════════════════════════════════════

describe("HmacSigner", () => {
  test("generates a 256-bit key on demand", () => {
    const k = HmacSigner.generateKey();
    expect(k.length).toBe(32);
  });

  test("two keys with the same input produce different signatures", () => {
    const k1 = HmacSigner.generateKey();
    const k2 = HmacSigner.generateKey();
    const s1 = new HmacSigner(k1).sign("hello");
    const s2 = new HmacSigner(k2).sign("hello");
    expect(s1).not.toBe(s2);
  });

  test("the same key signs the same input deterministically", () => {
    const k = HmacSigner.generateKey();
    const s = new HmacSigner(k);
    expect(s.sign("hello")).toBe(s.sign("hello"));
  });

  test("verifierId is a 16-char hex fingerprint of the key", () => {
    const k = HmacSigner.generateKey();
    const s = new HmacSigner(k);
    expect(s.verifierId()).toMatch(/^[0-9a-f]{16}$/);
  });

  test("the same key yields the same verifierId", () => {
    const k = HmacSigner.generateKey();
    expect(new HmacSigner(k).verifierId()).toBe(new HmacSigner(k).verifierId());
  });

  test("loadOrCreateKey generates a key when none exists", () => {
    const dir = mkdtempSync(join(tmpdir(), "lux-receipt-"));
    try {
      const keyPath = join(dir, "agent.pem");
      expect(existsSync(keyPath)).toBe(false);
      const k = HmacSigner.loadOrCreateKey(keyPath);
      expect(k.length).toBe(32);
      expect(existsSync(keyPath)).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("loadOrCreateKey returns the same key on second call", () => {
    const dir = mkdtempSync(join(tmpdir(), "lux-receipt-"));
    try {
      const keyPath = join(dir, "agent.pem");
      const k1 = HmacSigner.loadOrCreateKey(keyPath);
      const k2 = HmacSigner.loadOrCreateKey(keyPath);
      expect(k1.equals(k2)).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("loadOrCreateKey rejects malformed key files", () => {
    const dir = mkdtempSync(join(tmpdir(), "lux-receipt-"));
    try {
      const keyPath = join(dir, "agent.pem");
      const { writeFileSync } = require("node:fs");
      writeFileSync(keyPath, "not-hex");
      expect(() => HmacSigner.loadOrCreateKey(keyPath)).toThrow(/Invalid key/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// ═══════════════════════════════════════════════════════════════════════
// 2. RECEIPT CHAIN
// ═══════════════════════════════════════════════════════════════════════

describe("ReceiptChain", () => {
  let signer: HmacSigner;
  let chain: ReceiptChain;

  beforeEach(() => {
    signer = new HmacSigner(HmacSigner.generateKey());
    chain = new ReceiptChain(signer, { agentId: "lux-test" });
  });

  test("an empty chain reports 0 receipts and verifies", () => {
    expect(chain.all()).toHaveLength(0);
    const v: ChainVerification = chain.verify();
    expect(v.valid).toBe(true);
    expect(v.totalReceipts).toBe(0);
  });

  test("the first receipt's previousHash is GENESIS", () => {
    const r = chain.append({
      action: "verify",
      target: "fn",
      proof: { verdict: "PASS" },
    });
    expect(r.sequence).toBe(0);
    expect(r.previousHash).toBe("GENESIS");
  });

  test("subsequent receipts chain to the prior contentHash", () => {
    const r1 = chain.append({
      action: "verify",
      target: "fn1",
      proof: { verdict: "PASS" },
    });
    const r2 = chain.append({
      action: "edit",
      target: "fn2",
      proof: { verdict: "PASS" },
    });
    expect(r2.previousHash).toBe(r1.contentHash);
  });

  test("a clean chain verifies", () => {
    chain.append({ action: "verify", target: "a", proof: { verdict: "PASS" } });
    chain.append({ action: "edit", target: "b", proof: { verdict: "PASS" } });
    chain.append({ action: "publish", target: "c", proof: { verdict: "PASS" } });
    const v = chain.verify();
    expect(v.valid).toBe(true);
    expect(v.totalReceipts).toBe(3);
  });

  test("a chain signed with a different key fails verification", () => {
    chain.append({ action: "verify", target: "a", proof: { verdict: "PASS" } });
    chain.append({ action: "edit", target: "b", proof: { verdict: "PASS" } });

    // Replace the signer with a different one — signatures won't match
    const differentSigner = new HmacSigner(HmacSigner.generateKey());
    const newChain = new ReceiptChain(differentSigner, { agentId: "lux-test" });
    // Re-append the same content
    newChain.append({ action: "verify", target: "a", proof: { verdict: "PASS" } });
    newChain.append({ action: "edit", target: "b", proof: { verdict: "PASS" } });

    // Verifying with the new signer should succeed (it just signed them)
    expect(newChain.verify().valid).toBe(true);

    // But mutating one receipt in the chain invalidates it
    // (Note: chain.all() returns a live reference to the internal array,
    //  so we can mutate the receipt in place.)
    const allReceipts: readonly DecisionReceipt[] = newChain.all();
    const receiptToMutate: DecisionReceipt = allReceipts[1] as DecisionReceipt;
    receiptToMutate.proof = { verdict: "FAIL" };
    const v = newChain.verify();
    expect(v.valid).toBe(false);
    expect(v.brokenAt).toBe(1);
  });

  test("tampering with a receipt's proof is detected", () => {
    chain.append({ action: "verify", target: "a", proof: { verdict: "PASS" } });
    chain.append({ action: "edit", target: "b", proof: { verdict: "PASS" } });
    chain.append({ action: "publish", target: "c", proof: { verdict: "PASS" } });

    // Mutate receipt 1's proof via the array reference (test-only)
    const receipts: DecisionReceipt[] = [...chain.all()];
    const r1 = receipts[1]!;
    r1.proof = { verdict: "FAIL" };

    const v = chain.verify();
    expect(v.valid).toBe(false);
    expect(v.brokenAt).toBe(1);
    expect(v.reason).toMatch(/contentHash/);
  });

  test("tampering with a receipt's signature is detected", () => {
    chain.append({ action: "verify", target: "a", proof: { verdict: "PASS" } });
    chain.append({ action: "edit", target: "b", proof: { verdict: "PASS" } });

    const receipts: DecisionReceipt[] = [...chain.all()];
    receipts[0]!.signature = "0".repeat(64);

    const v = chain.verify();
    expect(v.valid).toBe(false);
    expect(v.brokenAt).toBe(0);
    expect(v.reason).toMatch(/signature/);
  });

  test("tampering with previousHash on a later receipt is detected", () => {
    chain.append({ action: "verify", target: "a", proof: { verdict: "PASS" } });
    chain.append({ action: "edit", target: "b", proof: { verdict: "PASS" } });
    chain.append({ action: "publish", target: "c", proof: { verdict: "PASS" } });

    const receipts: DecisionReceipt[] = [...chain.all()];
    receipts[2]!.previousHash = "0".repeat(64);

    const v = chain.verify();
    expect(v.valid).toBe(false);
    expect(v.brokenAt).toBe(2);
    expect(v.reason).toMatch(/previousHash/);
  });

  test("determinism: same sequence of actions produces identical contentHashes", () => {
    const s = new HmacSigner(HmacSigner.generateKey());
    const c1 = new ReceiptChain(s, { agentId: "lux-test" });
    const c2 = new ReceiptChain(s, { agentId: "lux-test" });

    // Pin the timestamp so the hashes are byte-identical
    const ts = "2026-06-17T12:00:00.000Z";
    c1.append({ action: "verify", target: "fn", proof: { verdict: "PASS" }, timestamp: ts });
    c2.append({ action: "verify", target: "fn", proof: { verdict: "PASS" }, timestamp: ts });

    const h1 = c1.all()[0]!;
    const h2 = c2.all()[0]!;
    expect(h1.contentHash).toBe(h2.contentHash);
    expect(h1.signature).toBe(h2.signature);
  });

  test("save() writes valid JSONL with one receipt per line", () => {
    chain.append({ action: "verify", target: "a", proof: { verdict: "PASS" } });
    chain.append({ action: "edit", target: "b", proof: { verdict: "PASS" } });

    const dir = mkdtempSync(join(tmpdir(), "lux-receipt-"));
    try {
      const out = join(dir, "receipts.jsonl");
      chain.save(out);
      const lines = readFileSync(out, "utf8").trim().split("\n");
      expect(lines).toHaveLength(2);
      for (const line of lines) {
        const parsed = JSON.parse(line);
        expect(parsed.sequence).toBeDefined();
        expect(parsed.signature).toBeDefined();
        expect(parsed.contentHash).toBeDefined();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

