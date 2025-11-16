"""
Common Modulus Attack on RSA

When two users share the same modulus n but have different coprime
public exponents e1 and e2, an attacker can recover a message m that
was encrypted for both users WITHOUT knowing the private keys.

Attack Method (Bezout's Identity):
1. Given: c1 = m^e1 mod n, c2 = m^e2 mod n, with gcd(e1, e2) = 1
2. Find: a, b such that a*e1 + b*e2 = 1 (Extended Euclidean Algorithm)
3. Compute: m = (c1^a * c2^b) mod n

This demonstrates why sharing moduli is catastrophically insecure.
"""

import sys
from pathlib import Path
import time
from typing import Tuple, Optional

sys.path.append(str(Path(__file__).parent.parent))

from core.math_utils import extended_gcd, gcd, mod_inverse


def common_modulus_attack(c1: int, c2: int, e1: int, e2: int, n: int) -> Optional[int]:
    """
    Perform common modulus attack to recover plaintext.
    
    Given two ciphertexts of the same message encrypted with different
    exponents sharing the same modulus.
    
    Args:
        c1: First ciphertext (m^e1 mod n)
        c2: Second ciphertext (m^e2 mod n)
        e1: First public exponent
        e2: Second public exponent
        n: Shared modulus
        
    Returns:
        Recovered message m, or None if attack fails
        
    Raises:
        ValueError: If e1 and e2 are not coprime
    """
    # Verify exponents are coprime
    g = gcd(e1, e2)
    if g != 1:
        raise ValueError(f"Exponents must be coprime: gcd({e1}, {e2}) = {g}")
    
    # Use Extended Euclidean Algorithm to find a, b
    # such that a*e1 + b*e2 = 1
    _, a, b = extended_gcd(e1, e2)
    
    # Compute m = (c1^a * c2^b) mod n
    # Handle negative exponents
    if a < 0:
        # c1^a = (c1^(-1))^|a|
        c1 = mod_inverse(c1, n)
        a = -a
    
    if b < 0:
        # c2^b = (c2^(-1))^|b|
        c2 = mod_inverse(c2, n)
        b = -b
    
    # Compute result
    m = (pow(c1, a, n) * pow(c2, b, n)) % n
    
    return m


def attack_common_modulus_rsa(c1: int, c2: int, e1: int, e2: int, n: int) -> dict:
    """
    Comprehensive common modulus attack with timing and analysis.
    
    Args:
        c1: First ciphertext
        c2: Second ciphertext
        e1: First public exponent
        e2: Second public exponent
        n: Shared modulus
        
    Returns:
        Dictionary with attack results
    """
    print("\nCommon Modulus Attack")
    print("=" * 50)
    print(f"Modulus bits: {n.bit_length()}")
    print(f"Exponent 1 (e1): {e1}")
    print(f"Exponent 2 (e2): {e2}")
    print(f"gcd(e1, e2): {gcd(e1, e2)}")
    
    # Check if attack is possible
    if gcd(e1, e2) != 1:
        print("\n✗ Attack impossible: exponents are not coprime")
        return {
            'success': False,
            'message': None,
            'reason': 'exponents_not_coprime'
        }
    
    print("\n✓ Exponents are coprime - attack possible!")
    
    # Find Bezout coefficients
    _, a, b = extended_gcd(e1, e2)
    print(f"\nBezout's identity: {a}*{e1} + {b}*{e2} = 1")
    print(f"Coefficients: a={a}, b={b}")
    
    # Perform attack
    print("\nPerforming attack...")
    start_time = time.time()
    
    try:
        message = common_modulus_attack(c1, c2, e1, e2, n)
        elapsed = time.time() - start_time
        
        print(f"✓ Attack successful!")
        print(f"  Recovered message: {message}")
        print(f"  Time: {elapsed:.6f} seconds")
        
        return {
            'success': True,
            'message': message,
            'time_seconds': elapsed,
            'bezout_a': a,
            'bezout_b': b
        }
    
    except Exception as e:
        elapsed = time.time() - start_time
        print(f"✗ Attack failed: {e}")
        
        return {
            'success': False,
            'message': None,
            'time_seconds': elapsed,
            'error': str(e)
        }


def demonstrate_common_modulus_attack():
    """
    Demonstrate common modulus attack.
    """
    print("\nCommon Modulus Attack Demo")
    print("=" * 60)
    
    # Create vulnerable scenario
    from weak_variants.common_modulus import CommonModulusRSA
    
    print("Setting up vulnerable scenario...")
    rsa = CommonModulusRSA(bits=512, num_users=2)
    keypairs = rsa.generate_keypairs()
    
    # Get parameters
    params = rsa.get_parameters()
    print(f"Shared modulus: {params['n_bits']} bits")
    print(f"User 1 exponent: {params['exponents'][0]}")
    print(f"User 2 exponent: {params['exponents'][1]}")
    
    # Encrypt same message for both users
    message = 424242
    print(f"\nOriginal message: {message}")
    
    c1 = rsa.encrypt(message, user_index=0)
    c2 = rsa.encrypt(message, user_index=1)
    
    print(f"Ciphertext 1: {c1}")
    print(f"Ciphertext 2: {c2}")
    
    # Perform attack
    result = attack_common_modulus_rsa(
        c1, c2,
        params['exponents'][0],
        params['exponents'][1],
        params['n']
    )
    
    if result['success']:
        print(f"\n✓ Successfully recovered message without private key!")
        print(f"  Original:  {message}")
        print(f"  Recovered: {result['message']}")
        print(f"  Match: {message == result['message']}")
        
        # Verify with actual decryption
        d1 = rsa.decrypt(c1, user_index=0)
        d2 = rsa.decrypt(c2, user_index=1)
        print(f"\nVerification with private keys:")
        print(f"  User 1 decrypts to: {d1}")
        print(f"  User 2 decrypts to: {d2}")
    
    return result


def explain_attack():
    """
    Explain the mathematical basis of the attack.
    """
    print("\n" + "=" * 60)
    print("Understanding the Attack")
    print("=" * 60)
    print("""
The common modulus attack exploits Bezout's identity:

Given:
  - Two ciphertexts: c1 = m^e1 mod n, c2 = m^e2 mod n
  - Coprime exponents: gcd(e1, e2) = 1
  
Bezout's identity guarantees integers a, b exist such that:
  a*e1 + b*e2 = 1

We can compute:
  m^1 = m^(a*e1 + b*e2)
      = m^(a*e1) * m^(b*e2)
      = (m^e1)^a * (m^e2)^b
      = c1^a * c2^b  (mod n)

Thus, we recover m without knowing d!

Defense: NEVER share moduli between different keypairs.
Each user must generate their own unique (p, q, n).
""")


if __name__ == "__main__":
    print("Common Modulus Attack Implementation")
    print("=" * 60)
    print("WARNING: Sharing moduli is catastrophically insecure!")
    print("=" * 60)
    
    result = demonstrate_common_modulus_attack()
    explain_attack()
    
    print("\n" + "=" * 60)
    print("Defense: Always use unique moduli for each keypair!")

