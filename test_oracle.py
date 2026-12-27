import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from oracle import build_receipt_preimage, build_settle_preimage, verify_receipt


class TestNeutralOracle(unittest.TestCase):
    def test_settle_preimage_valid(self):
        pre = build_settle_preimage("wag_123", "party_a", "https://example.com/proof")
        self.assertEqual(
            pre,
            "compute-wager:v1:settle\nwag_123\nparty_a\nhttps://example.com/proof",
        )

    def test_settle_preimage_invalid_outcome(self):
        with self.assertRaises(ValueError):
            build_settle_preimage("wag_123", "invalid", "")

    def test_verify_receipt_roundtrip(self):
        priv = Ed25519PrivateKey.generate()
        pub_hex = priv.public_key().public_bytes_raw().hex()
        receipt = {
            "wager_id": "wag_abc",
            "contract_kind": "sla_bond",
            "party_a": "agt_1",
            "party_b": "agt_2",
            "party_a_stake_micro_usd": 5000000,
            "party_b_stake_micro_usd": 0,
            "outcome": "party_a",
            "proof_url": "https://example.com/log",
            "party_a_sig_hex": "aa" * 64,
            "party_b_sig_hex": "bb" * 64,
            "oracle_pubkey_hex": "cc" * 32,
            "oracle_sig_hex": "dd" * 64,
            "settled_at": "2026-12-27T04:00:00Z",
        }
        preimage = build_receipt_preimage(receipt).encode("utf-8")
        receipt["clearinghouse_sig_hex"] = priv.sign(preimage).hex()
        self.assertTrue(verify_receipt(receipt, clearinghouse_pubkey_hex=pub_hex))

        # Tamper outcome -> must fail verification
        receipt["outcome"] = "party_b"
        self.assertFalse(verify_receipt(receipt, clearinghouse_pubkey_hex=pub_hex))


if __name__ == "__main__":
    unittest.main()
