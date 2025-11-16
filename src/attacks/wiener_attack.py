"""
Wiener's Attack on RSA

Wiener's attack uses continued fractions to recover the private exponent d
when d is small (specifically, when d < N^0.25 / 3).

The attack exploits the fact that e/n is close to 1/d when d is small,
and d can be found among the convergents of the continued fraction expansion of e/n.

Mathematical Background:
- When d < N^0.25 / 3, then k/d is a convergent of e/N
- Where k*d ≡ 1 (mod φ(N))
- By testing convergents, we can recover d

This demonstrates why using small private exponents is dangerous.
"""

import sys
from pathlib import Path
import math
import time
from typing import List, Tuple, Optional
from fractions import Fraction

sys.path.append(str(Path(__file__).parent.parent))

from core.math_utils import gcd


def continued_fraction(numerator: int, denominator: int) -> List[int]:
    """
    Compute continued fraction representation of numerator/denominator.
    
    A continued fraction representation is: [a0; a1, a2, a3, ...]
    where numerator/denominator = a0 + 1/(a1 + 1/(a2 + ...))
    
    Args:
        numerator: Numerator of fraction
        denominator: Denominator of fraction
        
    Returns:
        List of continued fraction coefficients
        
    Example:
        >>> continued_fraction(415, 93)
        [4, 2, 6, 7]
    """
    cf = []
    
    while denominator:
        quotient = numerator // denominator
        cf.append(quotient)
        numerator, denominator = denominator, numerator - quotient * denominator
    
    return cf


def convergents_from_cf(cf: List[int]) -> List[Tuple[int, int]]:
    """
    Compute convergents from continued fraction representation.
    
    Convergents are the rational approximations obtained by truncating
    the continued fraction at each step.
    
    Args:
        cf: Continued fraction coefficients
        
    Returns:
        List of (numerator, denominator) tuples for each convergent
        
    Example:
        >>> convergents_from_cf([4, 2, 6, 7])
        [(4, 1), (9, 2), (58, 13), (415, 93)]
    """
    convergents = []
    
    for i in range(len(cf)):
        if i == 0:
            num, den = cf[0], 1
        elif i == 1:
            num, den = cf[1] * cf[0] + 1, cf[1]
        else:
            # Recurrence relation
            num = cf[i] * convergents[-1][0] + convergents[-2][0]
            den = cf[i] * convergents[-1][1] + convergents[-2][1]
        
        convergents.append((num, den))
    
    return convergents


def is_perfect_square(n: int) -> bool:
    """
    Check if n is a perfect square using exact integer square root.
    
    Args:
        n: Number to check
        
    Returns:
        True if n is a perfect square, False otherwise
    """
    if n < 0:
        return False
    
    # Use exact integer square root to avoid float overflow
    root = math.isqrt(n)
    return root * root == n


def wiener_attack(e: int, n: int) -> Optional[int]:
    """
    Perform Wiener's attack to recover private exponent d.
    
    The attack works when d < N^0.25 / 3.
    
    Args:
        e: Public exponent
        n: RSA modulus
        
    Returns:
        Private exponent d if found, None otherwise
        
    Algorithm:
        1. Compute continued fraction of e/n
        2. For each convergent k/d:
           a. Check if k != 0
           b. Compute φ(n) from e*d - 1 = k*φ(n)
           c. Solve for p and q from n and φ(n)
           d. If p and q are valid, return d
    """
    # Compute continued fraction expansion of e/n
    cf = continued_fraction(e, n)
    convergents = convergents_from_cf(cf)
    
    # Test each convergent
    for k, d in convergents:
        if k == 0:
            continue
        
        # From ed ≡ 1 (mod φ(n)), we have ed - 1 = k*φ(n)
        # So φ(n) = (ed - 1) / k
        
        if (e * d - 1) % k != 0:
            continue
        
        phi_n = (e * d - 1) // k
        
        # From n = p*q and φ(n) = (p-1)(q-1) = n - (p+q) + 1
        # We get p + q = n - φ(n) + 1
        
        s = n - phi_n + 1  # s = p + q
        
        # Now solve: p + q = s, p*q = n
        # This gives: p^2 - s*p + n = 0
        # Discriminant: D = s^2 - 4n
        
        discriminant = s * s - 4 * n
        
        if discriminant < 0:
            continue
        
        if not is_perfect_square(discriminant):
            continue
        
        # Use exact integer square root
        sqrt_d = math.isqrt(discriminant)
        
        # Compute p and q
        p = (s + sqrt_d) // 2
        q = (s - sqrt_d) // 2
        
        # Verify
        if p * q == n and p > 1 and q > 1:
            return d
    
    return None


def attack_wiener_rsa(e: int, n: int, verify_d: Optional[int] = None) -> dict:
    """
    Comprehensive Wiener's attack with timing and analysis.
    
    Args:
        e: Public exponent
        n: RSA modulus
        verify_d: Optional actual d value for verification
        
    Returns:
        Dictionary with attack results
    """
    print("\nWiener's Attack (Continued Fractions)")
    print("=" * 50)
    print(f"Public exponent (e): {e}")
    print(f"Modulus bits: {n.bit_length()}")
    
    if verify_d:
        d_bits = verify_d.bit_length()
        n_bits = n.bit_length()
        ratio = d_bits / n_bits
        threshold = 0.25
        
        print(f"\nActual d bits: {d_bits}")
        print(f"d/n bit ratio: {ratio:.4f}")
        print(f"Vulnerable (d < N^0.25): {ratio < threshold}")
    
    print("\nPerforming attack...")
    start_time = time.time()
    
    recovered_d = wiener_attack(e, n)
    
    elapsed = time.time() - start_time
    
    if recovered_d is not None:
        print(f"✓ Attack successful!")
        print(f"  Recovered d: {recovered_d}")
        print(f"  d bits: {recovered_d.bit_length()}")
        print(f"  Time: {elapsed:.6f} seconds")
        
        # Verify if actual d provided
        if verify_d:
            match = recovered_d == verify_d
            print(f"  Verification: {match}")
            if not match:
                print(f"  Expected d: {verify_d}")
        
        return {
            'success': True,
            'd': recovered_d,
            'time_seconds': elapsed
        }
    else:
        print(f"✗ Attack failed")
        print(f"  Time: {elapsed:.6f} seconds")
        print(f"  Reason: d may be too large or attack conditions not met")
        
        return {
            'success': False,
            'd': None,
            'time_seconds': elapsed
        }


def demonstrate_wiener_attack():
    """
    Demonstrate Wiener's attack.
    """
    print("\nWiener's Attack Demo")
    print("=" * 60)
    
    # Create vulnerable key
    from weak_variants.small_d import SmallDRSA
    
    print("Generating RSA with small d (vulnerable)...")
    rsa = SmallDRSA(bits=512, d_bits_ratio=0.20)
    public, private = rsa.generate_keypair()
    
    params = rsa.get_parameters()
    print(f"Setup complete:")
    print(f"  Modulus: {params['n_bits']} bits")
    print(f"  Private d: {params['d_bits']} bits")
    print(f"  d/n ratio: {params['d_to_n_ratio']:.4f}")
    print(f"  Vulnerable: {params['vulnerable_to_wiener']}")
    
    # Perform attack
    result = attack_wiener_rsa(
        public.e,
        public.n,
        verify_d=private.d
    )
    
    if result['success']:
        print(f"\n✓ Successfully recovered private key!")
        
        # Test the recovered key
        print("\nTesting recovered key...")
        message = 12345
        ciphertext = pow(message, public.e, public.n)
        
        # Decrypt with recovered d
        decrypted = pow(ciphertext, result['d'], public.n)
        
        print(f"  Original message: {message}")
        print(f"  Ciphertext: {ciphertext}")
        print(f"  Decrypted: {decrypted}")
        print(f"  Success: {message == decrypted}")
    
    return result


def explain_wiener_attack():
    """
    Explain Wiener's attack.
    """
    print("\n" + "=" * 60)
    print("Understanding Wiener's Attack")
    print("=" * 60)
    print("""
Wiener's attack exploits small private exponents using continued fractions.

Key insight:
  When d < N^0.25 / 3, the fraction k/d is a convergent of e/N,
  where k*d ≡ 1 (mod φ(N))

Attack steps:
  1. Compute continued fraction expansion of e/N
  2. Calculate all convergents k/d
  3. For each convergent:
     - Compute φ(N) = (ed - 1) / k
     - Solve for p and q from N and φ(N)
     - If p and q are valid primes, d is found!

Defense:
  - Use d with similar bit length as N
  - Standard RSA automatically ensures d is large enough
  - Never artificially constrain d to be small

Vulnerability threshold: d < N^0.25
  - 1024-bit N: d must be < 256 bits to be vulnerable
  - 2048-bit N: d must be < 512 bits to be vulnerable
""")


if __name__ == "__main__":
    print("Wiener's Attack Implementation")
    print("=" * 60)
    print("WARNING: Small d is vulnerable to continued fractions attack!")
    print("=" * 60)
    
    result = demonstrate_wiener_attack()
    explain_wiener_attack()
    
    print("\n" + "=" * 60)
    print("Defense: Always use properly sized private exponents!")

