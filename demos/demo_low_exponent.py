"""
Demo: Small Public Exponent (e) Attack

Demonstrates attacks on RSA with small public exponent e (e.g., e=3).
When message m is small such that m^e < n, the ciphertext can be
recovered by simply taking the e-th root without needing the private key.
"""

import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent / 'src'))

from weak_variants.low_exponent import LowExponentRSA, create_vulnerable_scenario
from attacks.low_exponent_attack import attack_low_exponent_rsa, integer_root


def demo_low_exponent_attack():
    """Demonstrate small public exponent (e) attack."""
    print("=" * 70)
    print("DEMO: Small Public Exponent Attack (e=3)")
    print("=" * 70)
    
    # Create vulnerable scenario
    print("\n[SETUP] Creating vulnerable RSA with e=3...")
    rsa, message, ciphertext = create_vulnerable_scenario(bits=1024)
    
    # Ensure keys are generated
    assert rsa.public_key is not None, "Public key must be generated"
    
    print(f"✓ Setup complete")
    print(f"  Modulus: {rsa.public_key.n.bit_length()} bits")
    print(f"  Public exponent: e = {rsa.e}")
    print(f"  Original message: {message}")
    print(f"  Message as bytes: {message.to_bytes((message.bit_length() + 7) // 8, 'big')}")
    
    # Show the vulnerability
    print("\n[VULNERABILITY CHECK]")
    m_cubed = pow(message, 3)
    n = rsa.public_key.n
    
    print(f"  m^3 = {m_cubed}")
    print(f"  n   = {n}")
    print(f"  m^3 < n: {m_cubed < n}")
    
    if m_cubed < n:
        print("\n✗ VULNERABLE: No modular reduction occurred!")
        print("  The ciphertext is simply m^3, allowing direct cube root attack.")
    
    print(f"\n[ENCRYPTION]")
    print(f"  Ciphertext c = m^3 mod n")
    print(f"  c = {ciphertext}")
    
    # Perform the attack
    print("\n[ATTACK] Attempting low exponent attack...")
    print("-" * 70)
    
    result = attack_low_exponent_rsa(
        ciphertext,
        rsa.e,
        rsa.public_key.n,
        try_extended=True
    )
    
    if result['success']:
        print("\n" + "=" * 70)
        print("✓ ATTACK SUCCESSFUL!")
        print("=" * 70)
        print(f"Recovered message: {result['message']}")
        print(f"Original message:  {message}")
        print(f"Match: {result['message'] == message}")
        print(f"Attack time: {result['time_seconds']:.6f} seconds")
        print(f"Method: {result['method']}")
        
        # Show the attack calculation
        print("\n[ATTACK DETAILS]")
        print(f"  We computed: ∛c = ∛{ciphertext}")
        print(f"  Result: {result['message']}")
        print(f"  Verification: {result['message']}^3 = {pow(result['message'], 3)}")
        print(f"  Equals ciphertext: {pow(result['message'], 3) == ciphertext}")
    
    # Test with non-vulnerable message
    print("\n\n[COUNTER-EXAMPLE] Testing with larger message...")
    print("-" * 70)
    
    # Create a larger message
    large_message = int.from_bytes(b"This is a much longer message that won't be vulnerable" * 5, 'big')
    
    # Make sure it's less than n
    if large_message >= rsa.public_key.n:
        large_message = large_message % (rsa.public_key.n - 1)
    
    large_ciphertext = rsa.encrypt(large_message)
    
    print(f"Large message bits: {large_message.bit_length()}")
    print(f"m^3 < n: {pow(large_message, 3) < rsa.public_key.n}")
    
    # Try attack
    print("\nAttempting attack on larger message...")
    result2 = attack_low_exponent_rsa(
        large_ciphertext,
        rsa.e,
        rsa.public_key.n,
        try_extended=False
    )
    
    if not result2['success']:
        print("\n✓ Attack failed on properly sized message")
        print("  Modular reduction occurred, preventing simple root attack")
    
    # Summary
    print("\n" + "=" * 70)
    print("ATTACK SUMMARY")
    print("=" * 70)
    print("✗ VULNERABILITY: e=3 with small messages")
    print("  When m^e < n, no modular reduction occurs")
    print("  Attacker can simply compute the e-th root of ciphertext")
    print("\nDEFENSE:")
    print("  ✓ Always use padding (OAEP recommended)")
    print("  ✓ Padding ensures m^e > n even for small messages")
    print("  ✓ Alternatively, use e = 65537 (still use padding!)")
    print("  ✓ Never encrypt raw small values without padding")
    print("=" * 70)


if __name__ == "__main__":
    demo_low_exponent_attack()

