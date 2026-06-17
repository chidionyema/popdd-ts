/**
 * @lux/popdd — Public API
 *
 * POPDD is the cryptographic chain-of-custody layer for any proof system.
 * LUX (the PDD engine) uses it to sign verification results. Other
 * systems can use it to sign any auditable event.
 */

export {
  HmacSigner,
  ReceiptChain,
  type Signer,
  type DecisionReceipt,
  type ProofPayload,
  type ChainVerification,
} from "./receipt.js";
