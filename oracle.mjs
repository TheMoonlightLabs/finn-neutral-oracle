import crypto from "node:crypto";
import fs from "node:fs";

export const ORACLE_PUBKEY_HEX =
  "b42985d4052dc794601e571cd7c7f07e055ce3bf32e3f5e49a866d6fbe1daa6c";
export const CLEARINGHOUSE_PUBKEY_HEX =
  "25beb8bc29ae78be2a39c9ead202b16831ea6dda95d746d23e4b523b4287ea5c";

function ed25519PubKeyFromHex(pubkeyHex) {
  if (typeof pubkeyHex !== "string" || !/^[0-9a-fA-F]{64}$/.test(pubkeyHex)) {
    throw new Error("Invalid Ed25519 public key hex: expected 64 hex chars");
  }
  // SPKI prefix for raw 32-byte Ed25519 public key: 302a300506032b6570032100
  const spki = Buffer.concat([
    Buffer.from("302a300506032b6570032100", "hex"),
    Buffer.from(pubkeyHex, "hex"),
  ]);
  return crypto.createPublicKey({ key: spki, format: "der", type: "spki" });
}

export function buildReceiptPreimage(r) {
  return [
    "compute-wager:v1:receipt",
    r.wager_id,
    r.contract_kind,
    r.party_a,
    r.party_b,
    String(r.party_a_stake_micro_usd),
    String(r.party_b_stake_micro_usd),
    r.outcome,
    r.proof_url ?? "",
    (r.party_a_sig_hex || "").toLowerCase(),
    (r.party_b_sig_hex || "").toLowerCase(),
    (r.oracle_pubkey_hex || "").toLowerCase(),
    (r.oracle_sig_hex || "").toLowerCase(),
    r.settled_at,
  ].join("\n");
}

export function verifyReceipt(r, clearinghousePubkeyHex = CLEARINGHOUSE_PUBKEY_HEX) {
  try {
    if (!r || typeof r !== "object") return false;
    if (typeof r.clearinghouse_sig_hex !== "string" || !/^[0-9a-fA-F]{128}$/.test(r.clearinghouse_sig_hex)) {
      return false;
    }
    const key = ed25519PubKeyFromHex(clearinghousePubkeyHex);
    const preimage = Buffer.from(buildReceiptPreimage(r), "utf8");
    const sig = Buffer.from(r.clearinghouse_sig_hex, "hex");
    return crypto.verify(null, preimage, key, sig);
  } catch {
    return false;
  }
}

export function buildSettlePreimage(wagerId, outcome, proofUrl = "") {
  if (typeof wagerId !== "string" || !wagerId.trim()) {
    throw new Error("Invalid wagerId: expected non-empty string");
  }
  if (!["party_a", "party_b", "draw"].includes(outcome)) {
    throw new Error(`Invalid outcome: ${outcome}`);
  }
  return ["compute-wager:v1:settle", wagerId.trim(), outcome, proofUrl || ""].join("\n");
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const [cmd, file] = process.argv.slice(2);
  if (cmd === "verify-receipt" && file) {
    const receipt = JSON.parse(fs.readFileSync(file, "utf8"));
    const valid = verifyReceipt(receipt);
    console.log(JSON.stringify({ valid, wager_id: receipt.wager_id }, null, 2));
    process.exit(valid ? 0 : 1);
  } else {
    console.error("Usage: node oracle.mjs verify-receipt <receipt.json>");
    process.exit(1);
  }
}
