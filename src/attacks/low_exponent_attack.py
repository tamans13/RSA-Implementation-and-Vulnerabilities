"""
Low Exponent Attack on RSA

When RSA uses a small public exponent (e.g., e=3) without padding,
and the message m is small such that m^e < n, the ciphertext can be
recovered by simply taking the e-th root.

Attack: c = m^e (no modular reduction) → m = ∛c

This demonstrates why padding is essential with low exponents.
"""

import sys
from pathlib import Path
import time
from typing import Optional

sys.path.append(str(Path(__file__).parent.parent))


def integer_root(n: int, k: int) -> Optional[int]:
    """
    Compute the k-th integer root of n.
    
    Returns the largest integer r such that r^k <= n.
    
    Args:
        n: Number to find root of
        k: Root degree (e.g., 3 for cube root)
        
    Returns:
        k-th root if it's an integer, None otherwise
    """
    if n < 0:
        return None
    if n == 0:
        return 0
    if k == 1:
        return n
    
    # Use Newton's method for integer nth root to avoid float overflow
    # Start with a safe initial guess using bit length
    x = 1 << ((n.bit_length() + k - 1) // k)
    
    while True:
        # Newton: x_new = ((k-1)*x + n//x^(k-1)) // k
        x_pow_k_minus_1 = x ** (k - 1)
        x_new = ((k - 1) * x + n // x_pow_k_minus_1) // k
        
        if x_new >= x:
            break
        x = x_new
    
    # Check if x is an exact root
    if x ** k == n:
        return x
    
    # Also check x-1 in case of rounding
    if (x - 1) ** k == n:
        return x - 1
    
    return None


def low_exponent_attack(ciphertext: int, e: int, n: int) -> Optional[int]:
    """
    Perform low exponent attack on RSA ciphertext.
    
    If m^e < n (no modular reduction), we can recover m by computing
    the e-th root of c.
    
    Args:
        ciphertext: RSA ciphertext
        e: Public exponent
        n: RSA modulus
        
    Returns:
        Recovered message if attack successful, None otherwise
        
    Note:
        Attack only works when m^e < n
    """
    # Try direct root
    message = integer_root(ciphertext, e)
    
    if message is not None:
        # Verify the result
        if pow(message, e) == ciphertext:
            return message
        # Check if it matches modulo n
        if pow(message, e, n) == ciphertext:
            return message
    
    # Attack failed - message was likely larger
    return None


def low_exponent_attack_with_modulus_multiple(ciphertext: int, e: int, n: int,
                                               max_k: int = 1000) -> Optional[int]:
    """
    Extended low exponent attack that tries c + k*n for small k.
    
    Sometimes m^e = c + k*n for small k.
    
    Args:
        ciphertext: RSA ciphertext
        e: Public exponent
        n: RSA modulus
        max_k: Maximum multiplier to try
        
    Returns:
        Recovered message if attack successful, None otherwise
    """
    for k in range(max_k):
        candidate = ciphertext + k * n
        message = integer_root(candidate, e)
        
        if message is not None:
            # Verify
            if pow(message, e, n) == ciphertext:
                return message
    
    return None


def attack_low_exponent_rsa(ciphertext: int, e: int, n: int,
                            try_extended: bool = True) -> dict:
    """
    Comprehensive low exponent attack with timing and analysis.
    
    Args:
        ciphertext: RSA ciphertext
        e: Public exponent
        n: RSA modulus
        try_extended: If True, try extended attack with modulus multiples
        
    Returns:
        Dictionary with attack results
    """
    print(f"\nLow Exponent Attack (e={e})")
    print("=" * 50)
    print(f"Ciphertext: {ciphertext}")
    print(f"Modulus bits: {n.bit_length()}")
    
    # Try basic attack
    print("\nAttempting basic attack (direct root)...")
    start_time = time.time()
    message = low_exponent_attack(ciphertext, e, n)
    basic_time = time.time() - start_time
    
    if message is not None:
        print(f"✓ Success with basic attack!")
        print(f"  Recovered message: {message}")
        print(f"  Time: {basic_time:.6f} seconds")
        
        # Verify
        verification = pow(message, e, n) == ciphertext
        print(f"  Verification: {verification}")
        
        return {
            'success': True,
            'message': message,
            'method': 'basic',
            'time_seconds': basic_time
        }
    
    print(f"✗ Basic attack failed")
    
    # Try extended attack if requested
    if try_extended:
        print("\nAttempting extended attack (with modulus multiples)...")
        start_time = time.time()
        message = low_exponent_attack_with_modulus_multiple(ciphertext, e, n, max_k=100)
        extended_time = time.time() - start_time
        
        if message is not None:
            print(f"✓ Success with extended attack!")
            print(f"  Recovered message: {message}")
            print(f"  Time: {extended_time:.6f} seconds")
            
            # Verify
            verification = pow(message, e, n) == ciphertext
            print(f"  Verification: {verification}")
            
            return {
                'success': True,
                'message': message,
                'method': 'extended',
                'time_seconds': extended_time
            }
        
        print(f"✗ Extended attack failed")
    
    print("\nAttack unsuccessful - message may be too large")
    print("(m^e >= n, so modular reduction occurred)")
    
    return {
        'success': False,
        'message': None,
        'method': None,
        'time_seconds': basic_time
    }


def demonstrate_low_exponent_attack():
    """
    Demonstrate successful low exponent attack.
    """
    print("\nLow Exponent Attack Demo")
    print("=" * 60)
    
    # Create vulnerable scenario
    from weak_variants.low_exponent import create_vulnerable_scenario
    
    rsa, message, ciphertext = create_vulnerable_scenario(bits=1024)
    
    # Ensure keys are generated
    assert rsa.public_key is not None, "Public key must be generated"
    
    print(f"Setup: RSA with e=3, {rsa.public_key.n.bit_length()}-bit modulus")
    print(f"Original message: {message}")
    print(f"Message bytes: {message.to_bytes((message.bit_length() + 7) // 8, 'big')}")
    print(f"Ciphertext: {ciphertext}")
    
    # Check if vulnerable
    print(f"\nVulnerability check:")
    print(f"  m^3 = {pow(message, 3)}")
    print(f"  n   = {rsa.public_key.n}")
    print(f"  m^3 < n: {pow(message, 3) < rsa.public_key.n}")
    
    # Attack
    result = attack_low_exponent_rsa(ciphertext, rsa.e, rsa.public_key.n)
    
    if result['success']:
        print(f"\n✓ Attack successful!")
        print(f"  Original: {message}")
        print(f"  Recovered: {result['message']}")
        print(f"  Match: {message == result['message']}")
    
    return result


if __name__ == "__main__":
    print("Low Exponent Attack Implementation")
    print("=" * 60)
    print("WARNING: This attack works when e is small and m^e < n")
    print("=" * 60)
    
    demonstrate_low_exponent_attack()
    
    print("\n" + "=" * 60)
    print("Defense: Always use proper padding (OAEP) with RSA!")

