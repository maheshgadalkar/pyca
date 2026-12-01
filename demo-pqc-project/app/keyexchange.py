"""Finite-field Diffie-Hellman key exchange (quantum-vulnerable)."""
from cryptography.hazmat.primitives.asymmetric import dh


def generate_dh_parameters():
    # 2048-bit finite-field DH is broken by Shor's algorithm.
    return dh.generate_parameters(generator=2, key_size=2048)


def derive_shared_key(parameters, peer_public_key) -> bytes:
    private_key = parameters.generate_private_key()
    # Classical DH shared secret - no post-quantum protection.
    return private_key.exchange(peer_public_key)
