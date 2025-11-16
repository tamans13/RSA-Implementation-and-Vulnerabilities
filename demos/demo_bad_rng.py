#!/usr/bin/env python3
"""
Demo: Bad Random Number Generator Attacks

This demonstration shows catastrophic failures in RSA when the random number
generator (RNG) is flawed:

1. DUPLICATE PRIMES: When the RNG generates the same prime twice (p = q)
2. LOW ENTROPY: When the RNG has insufficient randomness (most bits hardcoded)

Both scenarios make RSA completely insecure and easily breakable.

EDUCATIONAL PURPOSE ONLY - Never use weak RNG in production!
"""

import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent / 'src'))

from weak_variants.bad_rng import BadRNGRSA, generate_low_entropy_prime
from attacks.bad_rng_attack import (
    demonstrate_perfect_square_attack,
    demonstrate_low_entropy_attack
)


def print_header(title: str):
    """Print a formatted header"""
    print("\n" + "="*70)
    print(f" {title}")
    print("="*70)


def scenario_1_duplicate_primes():
    """
    Scenario 1: Duplicate Primes (p = q)
    
    This catastrophic RNG failure occurs when the random number generator
    produces the same prime twice. This can happen due to:
    - Broken RNG implementation
    - Uninitialized or fixed seed
    - Lack of entropy source
    
    When p = q, n = p² is a perfect square and trivially factored.
    """
    print_header("SCENARIO 1: Duplicate Primes Attack (p = q)")
    
    print("\nSetting up RSA with duplicate primes (CATASTROPHIC FLAW)...")
    print("Simulating broken RNG that generates the same prime twice...")
    
    # Create RSA instance with duplicate primes
    rsa = BadRNGRSA(scenario="duplicate", bits=1024)
    public_key, private_key = rsa.generate_keypair()
    
    print(f"\nKey Generation Complete:")
    print(f"  Prime p: {rsa.p}")
    print(f"  Prime q: {rsa.q}")
    print(f"  p = q?: {rsa.p == rsa.q}")
    print(f"  Modulus n: {public_key.n}")
    print(f"  Bit length: {public_key.n.bit_length()} bits")
    
    # Encrypt a message
    message = 424242
    print(f"\nOriginal message: {message}")
    
    ciphertext = rsa.encrypt(message)
    print(f"Encrypted: {ciphertext}")
    
    # Verify legitimate decryption works
    decrypted = rsa.decrypt(ciphertext)
    print(f"Decrypted (with private key): {decrypted}")
    assert decrypted == message, "Decryption failed"
    
    # Now attempt the attack
    result = demonstrate_perfect_square_attack(public_key.n)
    
    if result["success"]:
        # Recover the private key
        p = result["p"]
        q = result["q"]
        
        print(f"\n{'='*70}")
        print(" ATTACK IMPACT: Complete Key Recovery")
        print(f"{'='*70}")
        print(f"\nWith p and q recovered, attacker can:")
        print(f"  1. Compute φ(n) = p(p-1) = {p * (p - 1)}")
        print(f"  2. Compute private exponent d")
        print(f"  3. Decrypt ALL messages!")
        
        # Demonstrate decryption with recovered key
        from core.math_utils import mod_inverse
        phi_n = p * (p - 1)
        d_recovered = mod_inverse(public_key.e, phi_n)
        
        from core.rsa_standard import textbook_rsa_decrypt
        decrypted_by_attacker = textbook_rsa_decrypt(ciphertext, d_recovered, public_key.n)
        
        print(f"\nAttacker decrypts ciphertext: {decrypted_by_attacker}")
        print(f"Original message:             {message}")
        print(f"Match: {decrypted_by_attacker == message}")


def scenario_2_low_entropy():
    """
    Scenario 2: Low Entropy Primes
    
    This occurs when the RNG has insufficient randomness:
    - Only a few bits are truly random
    - Most bits are hardcoded or predictable
    - Weak entropy source
    
    With only 16 random bits, there are only 2^16 = 65536 possible primes,
    making exhaustive search trivial.
    """
    print_header("SCENARIO 2: Low Entropy Primes Attack")
    
    bits = 1024
    random_bits = 16  # Increased from 10 to make prime finding more reliable
    
    print(f"\nSetting up RSA with low entropy primes (SEVERE WEAKNESS)...")
    print(f"  Total prime bits: {bits}")
    print(f"  Random bits: {random_bits}")
    print(f"  Fixed bits: {bits - random_bits}")
    print(f"  Keyspace per prime: 2^{random_bits} = {1 << random_bits:,} possible values")
    
    # Create RSA instance with low entropy
    rsa = BadRNGRSA(scenario="low_entropy", bits=bits, random_bits=random_bits)
    public_key, private_key = rsa.generate_keypair()
    
    print(f"\nKey Generation Complete:")
    print(f"  Prime p: {rsa.p}")
    print(f"  Prime q: {rsa.q}")
    print(f"  Modulus n: {public_key.n}")
    print(f"  Bit length: {public_key.n.bit_length()} bits")
    
    # Show the pattern in the primes
    assert rsa.p is not None and rsa.q is not None
    print(f"\nEntropy Analysis:")
    print(f"  p (binary): ...{bin(rsa.p)[-random_bits:]}")
    print(f"  q (binary): ...{bin(rsa.q)[-random_bits:]}")
    print(f"  Only the last {random_bits} bits vary!")
    
    # Encrypt a message
    message = 424242
    print(f"\nOriginal message: {message}")
    
    ciphertext = rsa.encrypt(message)
    print(f"Encrypted: {ciphertext}")
    
    # Verify legitimate decryption works
    decrypted = rsa.decrypt(ciphertext)
    print(f"Decrypted (with private key): {decrypted}")
    assert decrypted == message, "Decryption failed"
    
    # Now attempt the attack
    result = demonstrate_low_entropy_attack(public_key.n, bits, random_bits)
    
    if result["success"]:
        print(f"\n{'='*70}")
        print(" ATTACK IMPACT: Complete Key Recovery via Exhaustive Search")
        print(f"{'='*70}")
        print(f"\nExhaustive search complexity:")
        print(f"  Traditional RSA (1024-bit primes): ~2^512 operations (impossible)")
        print(f"  Low entropy RSA ({random_bits} random bits): ~2^{random_bits} = {result['attempts']} operations (trivial!)")
        print(f"\nThis is a reduction of ~2^{512 - random_bits} factor in security!")
        
        # Demonstrate decryption with recovered key
        p = result["p"]
        q = result["q"]
        
        from core.math_utils import mod_inverse, euler_phi
        phi_n = euler_phi(p, q)
        d_recovered = mod_inverse(public_key.e, phi_n)
        
        from core.rsa_standard import textbook_rsa_decrypt
        decrypted_by_attacker = textbook_rsa_decrypt(ciphertext, d_recovered, public_key.n)
        
        print(f"\nAttacker decrypts ciphertext: {decrypted_by_attacker}")
        print(f"Original message:             {message}")
        print(f"Match: {decrypted_by_attacker == message}")


def main():
    """Run all bad RNG attack scenarios"""
    
    print(f"\n{'='*70}")
    print(" BAD RNG ATTACKS ON RSA")
    print(f"{'='*70}")
    print("\nThis demo shows how flawed random number generation completely")
    print("breaks RSA security. We demonstrate two catastrophic RNG failures:")
    print("\n  1. DUPLICATE PRIMES: Same prime used twice (p = q)")
    print("  2. LOW ENTROPY: Insufficient randomness in prime generation")
    print("\nBoth scenarios allow trivial factorization and key recovery.")
    
    # Run scenarios
    scenario_1_duplicate_primes()
    print("\n" + "="*70)
    
    scenario_2_low_entropy()
    
    # Summary
    print(f"\n{'='*70}")
    print(" LESSONS LEARNED")
    print(f"{'='*70}")
    print("\n1. RNG Quality is CRITICAL:")
    print("   - Use cryptographically secure random number generators (CSRNG)")
    print("   - Ensure sufficient entropy (at least 128 bits for key material)")
    print("   - Never reuse random values")
    
    print("\n2. Common RNG Failures:")
    print("   - Unseeded or fixed-seed RNGs")
    print("   - Insufficient entropy sources")
    print("   - Predictable state")
    print("   - Lack of proper initialization")
    
    print("\n3. Real-World Examples:")
    print("   - Debian OpenSSL bug (2006-2008): only 15 bits of entropy!")
    print("   - Android SecureRandom (2013): predictable RNG state")
    print("   - Mining firmware (2014): hardcoded random values")
    
    print("\n4. Mitigation:")
    print("   - Use os.urandom() or secrets module in Python")
    print("   - Use /dev/urandom on Unix systems")
    print("   - Use CryptGenRandom on Windows")
    print("   - Regularly test RNG quality")
    
    print(f"\n{'='*70}")
    print(" Demo Complete!")
    print(f"{'='*70}\n")


if __name__ == "__main__":
    main()
