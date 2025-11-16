"""
Demo: Small Private Exponent (d) Attack

Demonstrates Wiener's attack on RSA with small private exponent d.
Uses continued fractions to recover d when d < N^0.25.
"""

import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent / 'src'))

from weak_variants.small_d import SmallDRSA
from attacks.wiener_attack import attack_wiener_rsa
from core.rsa_standard import RSAStandard


def demo_wiener_attack():
    """Demonstrate Wiener's attack on RSA with small private exponent."""
    print("=" * 70)
    print("DEMO: Small Private Exponent (d) Attack - Wiener's Method")
    print("=" * 70)
    
    # Scenario 1: Vulnerable - Small d
    print("\n[SCENARIO 1] Vulnerable RSA with Small d")
    print("-" * 70)
    
    rsa = SmallDRSA(bits=512, d_bits_ratio=0.20)
    public, private = rsa.generate_keypair()
    
    params = rsa.get_parameters()
    print(f"Generated RSA key with small private exponent:")
    print(f"  Modulus n: {params['n_bits']} bits")
    print(f"  Public exponent e: {params['e_bits']} bits")
    print(f"  Private exponent d: {params['d_bits']} bits")
    print(f"  d/n ratio: {params['d_to_n_ratio']:.6f}")
    
    # Calculate vulnerability threshold
    vulnerability_threshold = int(public.n ** 0.25)
    print(f"  Vulnerability threshold (d < N^0.25): {vulnerability_threshold.bit_length()} bits")
    print(f"  Actual d: {params['d_bits']} bits")
    print(f"  Vulnerable: {params['vulnerable_to_wiener']}")
    
    # Encrypt a message for demonstration
    message = 98765
    ciphertext = rsa.encrypt(message)
    print(f"\nEncrypted message: {message}")
    print(f"Ciphertext: {ciphertext}")
    
    # Attack with Wiener's method
    print("\nAttempting WIENER'S ATTACK (continued fractions)...")
    print("  → Computing continued fraction expansion of e/n...")
    print("  → Testing convergents to find d...")
    
    result = attack_wiener_rsa(public.e, public.n, verify_d=private.d)
    
    if result['success']:
        print(f"\n✓ ATTACK SUCCESSFUL!")
        print(f"  Recovered private exponent d: {result['d']}")
        print(f"  Actual private exponent d: {private.d}")
        print(f"  Match: {result['d'] == private.d}")
        print(f"  Time: {result['time_seconds']:.6f} seconds")
        print(f"  Convergents tested: {result.get('convergents_tested', 'N/A')}")
        
        # Now decrypt using recovered d
        decrypted = pow(ciphertext, result['d'], public.n)
        print(f"\nUsing recovered private key to decrypt:")
        print(f"  Decrypted: {decrypted}")
        print(f"  ✓ Match: {decrypted == message}")
        
        print(f"\n💡 EXPLANATION:")
        print(f"  When d < N^0.25, the fraction k/d appears as a convergent")
        print(f"  of the continued fraction expansion of e/n, where:")
        print(f"    e·d ≡ 1 (mod φ(n))")
        print(f"  Wiener's attack tests each convergent to recover d.")
    else:
        print(f"\n✗ Attack failed (unexpected for small d)")
        print(f"  Time: {result['time_seconds']:.6f} seconds")
    
    # Scenario 2: Secure - Properly sized d
    print("\n\n[SCENARIO 2] Secure RSA with Properly Sized d")
    print("-" * 70)
    
    rsa_secure = RSAStandard(bits=512)
    public_secure, private_secure = rsa_secure.generate_keypair()
    
    # Ensure keys are generated
    assert private_secure.d is not None, "Private key must be generated"
    
    # Get key sizes
    n_bits = public_secure.n.bit_length()
    e_bits = public_secure.e.bit_length()
    d_bits = private_secure.d.bit_length()
    d_to_n_ratio = d_bits / n_bits
    
    print(f"Generated secure RSA key:")
    print(f"  Modulus n: {n_bits} bits")
    print(f"  Public exponent e: {e_bits} bits")
    print(f"  Private exponent d: {d_bits} bits")
    print(f"  d/n ratio: {d_to_n_ratio:.6f}")
    
    # Check vulnerability
    vulnerability_threshold = int(public_secure.n ** 0.25)
    is_vulnerable = private_secure.d < vulnerability_threshold
    print(f"  Vulnerability threshold (N^0.25): {vulnerability_threshold.bit_length()} bits")
    print(f"  Vulnerable: {is_vulnerable}")
    
    # Try attack
    print("\nAttempting WIENER'S ATTACK on secure configuration...")
    result_secure = attack_wiener_rsa(public_secure.e, public_secure.n, verify_d=private_secure.d)
    
    if result_secure['success']:
        print(f"\n✗ UNEXPECTED: Attack succeeded on secure key!")
        print(f"  This should not happen with properly sized d.")
    else:
        print(f"\n✓ Attack failed as expected!")
        print(f"  Time: {result_secure['time_seconds']:.6f} seconds")
        print(f"  Reason: d is large enough (d ≥ N^0.25)")
        print(f"\n💡 The private exponent is properly sized, making it resistant")
        print(f"   to Wiener's attack. The continued fraction approach cannot")
        print(f"   recover d when it's sufficiently large.")
    
    # Summary
    print("\n" + "=" * 70)
    print("ATTACK SUMMARY")
    print("=" * 70)
    print("✗ VULNERABILITY: Small private exponent d")
    print("  When d < N^0.25, Wiener's attack can recover d from (e, n) alone")
    print("  using continued fractions.")
    print("\nATTACK METHOD:")
    print("  1. Compute continued fraction expansion of e/n")
    print("  2. Test convergents k/d as potential candidates")
    print("  3. Verify if d satisfies: e·d ≡ 1 (mod φ(n))")
    print("\nDEFENSE:")
    print("  ✓ Ensure d is large (typically d ≈ φ(n))")
    print("  ✓ Use standard key generation (e.g., e=65537)")
    print("  ✓ Never deliberately choose small d for 'efficiency'")
    print("  ✓ Use at least 2048-bit keys in production")
    print("=" * 70)


if __name__ == "__main__":
    demo_wiener_attack()
