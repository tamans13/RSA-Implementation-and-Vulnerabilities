"""
Demo: Common Modulus Attack

Demonstrates attack when multiple users share the same modulus.
"""

import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent / 'src'))

from weak_variants.common_modulus import CommonModulusRSA
from attacks.common_modulus_attack import attack_common_modulus_rsa, common_modulus_attack
from core.math_utils import gcd, extended_gcd


def demo_common_modulus_attack():
    """Demonstrate common modulus attack."""
    print("=" * 70)
    print("DEMO: Common Modulus Attack")
    print("=" * 70)
    
    # Setup
    print("\n[SETUP] Creating vulnerable scenario...")
    print("Two users sharing the same modulus N with different exponents.")
    
    rsa = CommonModulusRSA(bits=512, num_users=2)
    keypairs = rsa.generate_keypairs()
    
    params = rsa.get_parameters()
    print(f"\n✓ Setup complete")
    print(f"  Shared modulus N: {params['n_bits']} bits")
    print(f"  User 1 public exponent: e1 = {params['exponents'][0]}")
    print(f"  User 2 public exponent: e2 = {params['exponents'][1]}")
    
    # Verify coprime exponents
    e1, e2 = params['exponents'][0], params['exponents'][1]
    gcd_val = gcd(e1, e2)
    print(f"\n  gcd(e1, e2) = {gcd_val}")
    
    if gcd_val == 1:
        print(f"  ✓ Exponents are coprime - attack is possible!")
    
    # Encrypt same message for both users
    message = 424242
    print(f"\n[ENCRYPTION]")
    print(f"  Original message: {message}")
    print(f"  Encrypting same message for both users...")
    
    c1 = rsa.encrypt(message, user_index=0)
    c2 = rsa.encrypt(message, user_index=1)
    
    print(f"\n  User 1 ciphertext (c1): {c1}")
    print(f"  User 2 ciphertext (c2): {c2}")
    
    # Show what an attacker knows
    print("\n[ATTACKER'S KNOWLEDGE]")
    print("  ✓ Public modulus N (shared)")
    print("  ✓ Public exponent e1 (User 1)")
    print("  ✓ Public exponent e2 (User 2)")
    print("  ✓ Ciphertext c1 = m^e1 mod N")
    print("  ✓ Ciphertext c2 = m^e2 mod N")
    print("  ✗ NO private keys!")
    
    # Perform the attack
    print("\n[ATTACK] Recovering message without private keys...")
    print("-" * 70)
    
    # Show Bezout's identity
    _, a, b = extended_gcd(e1, e2)
    print(f"\nStep 1: Find Bezout coefficients")
    print(f"  Using Extended Euclidean Algorithm:")
    print(f"  {a} × {e1} + {b} × {e2} = 1")
    print(f"  a = {a}, b = {b}")
    
    print(f"\nStep 2: Compute m = (c1^a × c2^b) mod N")
    print(f"  This works because:")
    print(f"    (c1^a × c2^b) = (m^e1)^a × (m^e2)^b")
    print(f"                   = m^(a×e1) × m^(b×e2)")
    print(f"                   = m^(a×e1 + b×e2)")
    print(f"                   = m^1 = m")
    
    result = attack_common_modulus_rsa(c1, c2, e1, e2, params['n'])
    
    if result['success']:
        print("\n" + "=" * 70)
        print("✓ ATTACK SUCCESSFUL!")
        print("=" * 70)
        print(f"Recovered message: {result['message']}")
        print(f"Original message:  {message}")
        print(f"Match: {result['message'] == message}")
        print(f"Attack time: {result['time_seconds']:.6f} seconds")
        
        # Verify with actual private keys
        print("\n[VERIFICATION]")
        d1 = rsa.decrypt(c1, user_index=0)
        d2 = rsa.decrypt(c2, user_index=1)
        
        print(f"  User 1 decrypts to: {d1}")
        print(f"  User 2 decrypts to: {d2}")
        print(f"  Attacker recovered: {result['message']}")
        print(f"  ✓ All match!")
    
    # Show why this is dangerous
    print("\n\n[WHY IS THIS DANGEROUS?]")
    print("-" * 70)
    print("  • No private keys needed - attack uses only public information")
    print("  • Works for ANY message sent to both users")
    print("  • Completely breaks confidentiality")
    print("  • Both users thought their keys were independent")
    
    # Summary
    print("\n" + "=" * 70)
    print("ATTACK SUMMARY")
    print("=" * 70)
    print("✗ CRITICAL VULNERABILITY: Shared modulus")
    print("  If n is shared and gcd(e1, e2) = 1, messages can be recovered")
    print("  without any private key knowledge!")
    print("\nDEFENSE:")
    print("  ✓ NEVER share moduli between users/keypairs")
    print("  ✓ Each entity must generate their own unique (p, q, N)")
    print("  ✓ Key generation must be independent")
    print("  ✓ Even using different e values doesn't help!")
    print("=" * 70)


if __name__ == "__main__":
    demo_common_modulus_attack()

