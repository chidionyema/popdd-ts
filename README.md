# @lux/popdd

**POPDD — Proof of Proof-Driven Development.**

Cryptographic chain-of-custody for any proof system. Zero external dependencies. TypeScript + Node.

```
┌──────────────────────────────────────────────────────┐
│ ReceiptChain                                          │
│                                                      │
│  Receipt 0 (GENESIS)  →  Receipt 1  →  Receipt 2     │
│  contentHash: a3f2b1  →  hash: 8c4e9d  →  hash: ...  │
│  signature: ed25a1    →  sig: 7fb02c  →  sig: ...     │
│       ↑                  ↑                ↑          │
│   HMAC-SHA256         chained to       chained to    │
│   with agent key      previous         previous      │
└──────────────────────────────────────────────────────┘
```

## Why POPDD

When an AI agent verifies your code, you get a *verdict*. POPDD gives you a *receipt*: a cryptographically signed, hash-chained, tamper-evident record of every action. If anything — including the agent that produced it — modifies the chain after the fact, the chain breaks at exactly that step.

POPDD is the chain-of-custody layer. LUX is the proof engine that uses it. They're independent: POPDD doesn't require LUX, and LUX doesn't require POPDD.

## Install

```bash
npm install @lux/popdd
```

For local development against a sibling repo:

```json
{
  "dependencies": {
    "@lux/popdd": "file:../popdd-ts"
  }
}
```

## Usage

```typescript
import { HmacSigner, ReceiptChain } from "@lux/popdd";

// One-time setup (load or generate signing key)
const signer = new HmacSigner(
  HmacSigner.loadOrCreateKey("./.lux/keys/agent.pem")
);

const chain = new ReceiptChain(signer, { agentId: "my-agent" });

// Sign any action
chain.append({
  action: "verify",
  target: "calculateDiscount",
  proof: { verdict: "PASS", passedClauses: 10000, totalClauses: 10000 },
});

chain.append({
  action: "edit",
  target: "src/pricing.ts",
  proof: { sha256: "abc123...", diffLines: 12 },
});

chain.append({
  action: "publish",
  target: "v1.2.3",
  proof: { verdict: "PASS" },
});

// Verify the chain
const result = chain.verify();
// → { valid: true, totalReceipts: 3 }

// Persist
chain.save("./.lux/receipts/2026-06-17.jsonl");
```

## What POPDD Proves

| Property | How |
|---|---|
| **Authenticity** | Each receipt is signed by the agent's key |
| **Integrity** | Each receipt's content is hashed; signature covers the hash |
| **Order** | Each receipt's `previousHash` = prior receipt's `contentHash` |
| **Tamper detection** | Any modification breaks the chain at the modified step |
| **Local-only signing** | Keys never leave the host (no remote signing service) |

## What POPDD Does NOT Prove

POPDD is a chain-of-custody layer, not a trust oracle.

- **It does not prove the agent's reasoning was correct** — that's what LUX's L1-L4 proofs are for.
- **It does not prove the agent is honest** — a compromised signing key produces "valid" chains.
- **It does not prove the human wasn't coerced** — out of scope.

For the trust boundary: use hardware-backed keys, human-in-the-loop signing for high-stakes actions, and key rotation policies.

## API

### `HmacSigner`

```typescript
// Default signer — HMAC-SHA256, zero dependencies
new HmacSigner(key: Buffer)
HmacSigner.generateKey(): Buffer
HmacSigner.loadOrCreateKey(path: string): Buffer
HmacSigner.saveKey(key: Buffer, path: string): void
signer.sign(data: Buffer | string): string
signer.verifierId(): string  // 16-char hex fingerprint
```

### `ReceiptChain`

```typescript
new ReceiptChain(signer: Signer, meta: { agentId: string })
chain.append({ action, target, proof, timestamp? }): DecisionReceipt
chain.all(): readonly DecisionReceipt[]
chain.verify(): ChainVerification
chain.save(path: string): void
chain.verifierId(): string
```

### `Signer` interface (for custom algorithms)

```typescript
interface Signer {
  sign(data: Buffer | string): string;
  verifierId(): string;
}
```

For multi-party audit, implement with Ed25519:

```typescript
import { ed25519 } from "@noble/curves/ed25519";

class Ed25519Signer implements Signer {
  constructor(
    private privateKey: Uint8Array,
    public publicKey: Uint8Array,
  ) {}
  sign(data: Buffer | string): string {
    const buf = typeof data === "string" ? Buffer.from(data) : data;
    return Buffer.from(ed25519.sign(buf, this.privateKey)).toString("hex");
  }
  verifierId(): string {
    return Buffer.from(this.publicKey).toString("hex").slice(0, 16);
  }
}
```

## License

MIT

## Related

- **LUX** — [github.com/chidionyema/lux](https://github.com/chidionyema/lux) — the proof engine that uses POPDD
- **popdd-py** — Python implementation of the same API
- **POPDD article** — [the LinkedIn piece on why we built this]
