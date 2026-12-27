import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { buildReceiptPreimage, buildSettlePreimage, verifyReceipt } from "./oracle.mjs";

test("buildSettlePreimage formats valid outcome", () => {
  assert.equal(
    buildSettlePreimage("wag_123", "party_a", "https://example.com/proof"),
    "compute-wager:v1:settle\nwag_123\nparty_a\nhttps://example.com/proof"
  );
});

test("buildSettlePreimage rejects invalid outcome", () => {
  assert.throws(() => buildSettlePreimage("wag_123", "invalid", ""));
  assert.throws(() => buildSettlePreimage("", "party_a", ""));
  assert.throws(() => buildSettlePreimage(null, "party_a", ""));
});

test("verifyReceipt validates and rejects tampered receipts", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" });
  const pubHex = spki.subarray(spki.length - 32).toString("hex");

  const receipt = {
    wager_id: "wag_abc",
    contract_kind: "sla_bond",
    party_a: "agt_1",
    party_b: "agt_2",
    party_a_stake_micro_usd: 5000000,
    party_b_stake_micro_usd: 0,
    outcome: "party_a",
    proof_url: "https://example.com/log",
    party_a_sig_hex: "aa".repeat(64),
    party_b_sig_hex: "bb".repeat(64),
    oracle_pubkey_hex: "cc".repeat(32),
    oracle_sig_hex: "dd".repeat(64),
    settled_at: "2026-12-27T04:00:00Z",
  };
  const preimage = Buffer.from(buildReceiptPreimage(receipt), "utf8");
  receipt.clearinghouse_sig_hex = crypto.sign(null, preimage, privateKey).toString("hex");

  assert.equal(verifyReceipt(receipt, pubHex), true);
  assert.equal(verifyReceipt(null, pubHex), false);
  assert.equal(verifyReceipt(receipt, "bad_hex"), false);
  receipt.outcome = "party_b";
  assert.equal(verifyReceipt(receipt, pubHex), false);
});
