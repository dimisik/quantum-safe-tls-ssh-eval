"""
Post-Quantum KEM and Signature Primitives (Tables 1 & 2 of CoNEXT '20)
plus Live Rust/OpenSSL Benchmarks via ``cryptography`` (>= 48.0) for
FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and Hybrid ECDH+ML-KEM Key Exchange.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class KEMSpec:
    """Key Exchange / KEM parameters from CoNEXT '20 Table 1."""

    notation: str
    name: str
    family: str
    nist_level: str
    public_key_bytes: int
    secret_key_bytes: int
    ciphertext_bytes: int
    keygen_ms: float
    encaps_ms: float
    decaps_ms: float
    optimization: str
    status_2026: str


@dataclass(frozen=True)
class SigSpec:
    """Signature algorithm parameters from CoNEXT '20 Table 2."""

    notation: str
    name: str
    family: str
    nist_level: str
    public_key_bytes: int
    private_key_bytes: int
    signature_bytes: int
    sign_ms: float
    verify_ms: float
    optimization: str
    status_2026: str


# ---------------------------------------------------------------------------
# CoNEXT '20 Table 1: Key Exchange Algorithms
# ---------------------------------------------------------------------------
CONEXT20_KEMS: dict[str, KEMSpec] = {
    "ecdhp256": KEMSpec("ecdhp256", "ECDH NIST P-256", "ECDL", "Classical", 32, 32, 32, 0.13, 0.13, 0.13, "OpenSSL", "Classical baseline"),
    "ecdhp384": KEMSpec("ecdhp384", "ECDH NIST P-384", "ECDL", "Classical", 48, 48, 48, 1.95, 1.95, 1.95, "OpenSSL", "Classical baseline (SSH control)"),
    "kyb512": KEMSpec("kyb512", "Kyber-512", "Module-LWE", "Level 1", 800, 1632, 736, 0.09, 0.08, 0.06, "AVX2", "Standardized: FIPS 203 ML-KEM-512"),
    "nh512": KEMSpec("nh512", "NewHope-512-CCA", "Ring-LWE", "Level 1", 928, 1888, 1120, 0.09, 0.09, 0.07, "-", "Eliminated after NIST Round 2 (archived)"),
    "kyb768": KEMSpec("kyb768", "Kyber-768", "Module-LWE", "Level 3", 1184, 2400, 1088, 0.13, 0.12, 0.10, "AVX2", "Standardized: FIPS 203 ML-KEM-768 (OpenSSL 3.5 & OpenSSH 9.9+ default hybrid)"),
    "hrss": KEMSpec("hrss", "NTRU-HRSS-701", "NTRU", "Level 3", 1138, 1450, 1138, 10.18, 0.43, 1.18, "-", "Eliminated after NIST Round 3 (archived)"),
}

# ---------------------------------------------------------------------------
# CoNEXT '20 Table 2: Signature Algorithms (AVX2-optimized in liboqs)
# ---------------------------------------------------------------------------
CONEXT20_SIGS: dict[str, SigSpec] = {
    "rsa2048": SigSpec("rsa2048", "RSA 2048", "Integer Factorization", "Classical", 259, 256, 256, 0.54, 0.02, "OpenSSL", "Classical baseline"),
    "dil3": SigSpec("dil3", "Dilithium III", "Module-LWE", "Level 2", 1472, 3504, 2701, 0.32, 0.22, "AVX2", "Standardized: FIPS 204 ML-DSA-44/65"),
    "sph128": SigSpec("sph128", "SPHINCS+ SHA256-128f-simple", "Hash-Based", "Level 1", 32, 64, 16976, 15.93, 1.98, "AVX2", "Standardized: FIPS 205 SLH-DSA-SHA2-128f"),
    "dil4": SigSpec("dil4", "Dilithium IV", "Module-LWE", "Level 3", 1760, 3856, 3366, 0.38, 0.28, "AVX2", "Standardized: FIPS 204 ML-DSA-65/87"),
    "sph192": SigSpec("sph192", "SPHINCS+ SHA256-192f-simple", "Hash-Based", "Level 3", 48, 96, 35664, 26.99, 4.14, "AVX2", "Standardized: FIPS 205 SLH-DSA-SHA2-192f"),
}


def benchmark_live_hybrid_and_pq(iterations: int = 40) -> list[dict[str, Any]]:
    """
    Live cryptographic benchmarks using ``cryptography`` (>= 48.0) native Rust/OpenSSL
    implementations of FIPS 203 ML-KEM-768/1024, Hybrid X25519+ML-KEM-768,
    FIPS 204 ML-DSA-44/65/87, and classical X25519 / ECDH P-256 / RSA-2048.
    """
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, mldsa, mlkem, padding, rsa, x25519

    results: list[dict[str, Any]] = []

    # 1. Classical & PQ KEMs + Hybrid X25519+ML-KEM-768 (used in OpenSSL 3.5 & OpenSSH 9.9+)
    t0 = time.perf_counter()
    for _ in range(iterations):
        a = x25519.X25519PrivateKey.generate()
        b = x25519.X25519PrivateKey.generate()
        _ = a.exchange(b.public_key())
    x25519_ms = ((time.perf_counter() - t0) / iterations) * 1000.0
    results.append({"primitive": "X25519 (Classical KEX)", "pk_bytes": 32, "ct_or_sig_bytes": 32, "roundtrip_compute_ms": round(x25519_ms, 3)})

    for name, cls in (("ML-KEM-768 (FIPS 203)", mlkem.MLKEM768PrivateKey), ("ML-KEM-1024 (FIPS 203)", mlkem.MLKEM1024PrivateKey)):
        sk = cls.generate()
        pk = sk.public_key()
        pk_b = pk.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        t0 = time.perf_counter()
        ct = b""
        for _ in range(iterations):
            sk_i = cls.generate()
            ss1, ct = sk_i.public_key().encapsulate()
            ss2 = sk_i.decapsulate(ct)
            assert ss1 == ss2
        total_ms = ((time.perf_counter() - t0) / iterations) * 1000.0
        results.append({"primitive": name, "pk_bytes": len(pk_b), "ct_or_sig_bytes": len(ct), "roundtrip_compute_ms": round(total_ms, 3)})

    # Hybrid X25519 + ML-KEM-768 (matches OpenSSH mlkem768x25519-sha256 & TLS X25519MLKEM768)
    t0 = time.perf_counter()
    for _ in range(iterations):
        xa = x25519.X25519PrivateKey.generate()
        xb = x25519.X25519PrivateKey.generate()
        _ = xa.exchange(xb.public_key())
        ksk = mlkem.MLKEM768PrivateKey.generate()
        _, ct = ksk.public_key().encapsulate()
        _ = ksk.decapsulate(ct)
    hyb_ms = ((time.perf_counter() - t0) / iterations) * 1000.0
    results.append({"primitive": "Hybrid X25519+ML-KEM-768", "pk_bytes": 32 + 1184, "ct_or_sig_bytes": 32 + 1088, "roundtrip_compute_ms": round(hyb_ms, 3)})

    # 2. Signatures (RSA-2048 vs ML-DSA-44/65/87)
    msg = b"TLS 1.3 / SSHv2 Exchange Hash Transcript"
    rsa_sk = rsa.generate_private_key(65537, 2048)
    rsa_pk = rsa_sk.public_key()
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
    t0 = time.perf_counter()
    sig = b""
    for _ in range(iterations):
        sig = rsa_sk.sign(msg, pss, hashes.SHA256())
        rsa_pk.verify(sig, msg, pss, hashes.SHA256())
    rsa_ms = ((time.perf_counter() - t0) / iterations) * 1000.0
    results.append({"primitive": "RSA-2048 (Sign+Verify)", "pk_bytes": 270, "ct_or_sig_bytes": len(sig), "roundtrip_compute_ms": round(rsa_ms, 3)})

    for name, cls in (
        ("ML-DSA-44 (Sign+Verify)", mldsa.MLDSA44PrivateKey),
        ("ML-DSA-65 (Sign+Verify)", mldsa.MLDSA65PrivateKey),
        ("ML-DSA-87 (Sign+Verify)", mldsa.MLDSA87PrivateKey),
    ):
        sk = cls.generate()
        pk = sk.public_key()
        pk_b = pk.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        t0 = time.perf_counter()
        sig = b""
        for _ in range(iterations):
            sig = sk.sign(msg)
            pk.verify(sig, msg)
        ms = ((time.perf_counter() - t0) / iterations) * 1000.0
        results.append({"primitive": name, "pk_bytes": len(pk_b), "ct_or_sig_bytes": len(sig), "roundtrip_compute_ms": round(ms, 3)})

    return results
