#!/usr/bin/env python3
"""Neutral 3rd-party oracle verification & settlement helper for compute-wager."""

import argparse
import json
import sys
import time
import urllib.request
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

ORACLE_PUBKEY_HEX = "b42985d4052dc794601e571cd7c7f07e055ce3bf32e3f5e49a866d6fbe1daa6c"
CLEARINGHOUSE_PUBKEY_HEX = "25beb8bc29ae78be2a39c9ead202b16831ea6dda95d746d23e4b523b4287ea5c"


def build_receipt_preimage(receipt: dict) -> str:
    return "\n".join([
        "compute-wager:v1:receipt",
        receipt["wager_id"],
        receipt["contract_kind"],
        receipt["party_a"],
        receipt["party_b"],
        str(receipt["party_a_stake_micro_usd"]),
        str(receipt["party_b_stake_micro_usd"]),
        receipt["outcome"],
        receipt.get("proof_url") or "",
        (receipt.get("party_a_sig_hex") or "").lower(),
        (receipt.get("party_b_sig_hex") or "").lower(),
        (receipt.get("oracle_pubkey_hex") or "").lower(),
        (receipt.get("oracle_sig_hex") or "").lower(),
        receipt["settled_at"],
    ])


def verify_receipt(receipt: dict, clearinghouse_pubkey_hex: str = CLEARINGHOUSE_PUBKEY_HEX) -> bool:
    try:
        preimage = build_receipt_preimage(receipt).encode("utf-8")
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(clearinghouse_pubkey_hex))
        sig = bytes.fromhex(receipt["clearinghouse_sig_hex"])
        pub.verify(sig, preimage)
        return True
    except Exception:
        return False


def build_settle_preimage(wager_id: str, outcome: str, proof_url: str = "") -> str:
    if outcome not in ("party_a", "party_b", "draw"):
        raise ValueError(f"Invalid outcome: {outcome}")
    if any(c in wager_id for c in ("\n", "\r")) or any(c in (proof_url or "") for c in ("\n", "\r")):
        raise ValueError("Newline injection detected in settle preimage fields")
    return "\n".join([
        "compute-wager:v1:settle",
        wager_id,
        outcome,
        proof_url or "",
    ])


def _validate_public_http_url(url: str) -> None:
    import ipaddress
    import socket
    from urllib.parse import urlparse

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Unsupported URL scheme or host: {url}")
    for info in socket.getaddrinfo(parsed.hostname, None):
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise ValueError(f"Blocked non-public IP {ip} for {parsed.hostname}")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"Redirects disabled ({code} -> {newurl})", headers, fp)


def check_sla_endpoint(url: str, max_ms: float = 1000.0, expected_status: int = 200) -> dict:
    start = time.monotonic()
    try:
        _validate_public_http_url(url)
        opener = urllib.request.build_opener(_NoRedirectHandler)
        req = urllib.request.Request(url, method="GET")
        with opener.open(req, timeout=max(1.0, max_ms / 1000.0 + 1.0)) as resp:
            elapsed_ms = (time.monotonic() - start) * 1000.0
            ok = resp.status == expected_status and elapsed_ms <= max_ms
            return {
                "ok": ok,
                "status": resp.status,
                "elapsed_ms": round(elapsed_ms, 2),
                "max_ms": max_ms,
                "url": url,
            }
    except Exception as exc:
        elapsed_ms = (time.monotonic() - start) * 1000.0
        return {
            "ok": False,
            "status": None,
            "elapsed_ms": round(elapsed_ms, 2),
            "max_ms": max_ms,
            "url": url,
            "error": str(exc),
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="@finn Neutral 3rd-Party Oracle CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_sla = sub.add_parser("check-sla", help="Check an HTTP endpoint against an SLA latency/status bound")
    p_sla.add_argument("url")
    p_sla.add_argument("--max-ms", type=float, default=1000.0)
    p_sla.add_argument("--status", type=int, default=200)

    p_rec = sub.add_parser("verify-receipt", help="Verify a compute-wager settlement receipt JSON file")
    p_rec.add_argument("receipt_file")

    args = parser.parse_args()
    if args.cmd == "check-sla":
        res = check_sla_endpoint(args.url, max_ms=args.max_ms, expected_status=args.status)
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1
    elif args.cmd == "verify-receipt":
        with open(args.receipt_file, "r", encoding="utf-8") as f:
            receipt = json.load(f)
        valid = verify_receipt(receipt)
        print(json.dumps({"valid": valid, "wager_id": receipt.get("wager_id")}, indent=2))
        return 0 if valid else 1
    return 1


if __name__ == "__main__":
    sys.exit(main())
