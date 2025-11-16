"""
Factorization Attacks on RSA

Implements various factorization methods to break RSA with weak primes:
1. Trial Division - Simple but effective for small factors
2. Fermat's Factorization - Efficient when factors are close together

These attacks demonstrate why choosing appropriate prime sizes is critical.
"""

import sys
from pathlib import Path
import math
import time
from typing import Optional, Tuple

sys.path.append(str(Path(__file__).parent.parent))

from utils.prime_generator import list_small_primes
from core.math_utils import gcd, is_prime


def trial_division(n: int, limit: Optional[int] = None) -> Optional[Tuple[int, int]]:
    """
    Factor n using trial division.
    
    Tests all primes up to sqrt(n) or limit, whichever is smaller.
    Effective for numbers with small prime factors.
    
    Args:
        n: Number to factor
        limit: Maximum value to try (default: sqrt(n))
        
    Returns:
        Tuple (p, q) if factorization found, None otherwise
        
    Example:
        >>> trial_division(15)
        (3, 5)
    """
    if n < 2:
        return None
    
    if limit is None:
        limit = int(math.sqrt(n)) + 1
    else:
        limit = min(limit, int(math.sqrt(n)) + 1)
    
    # Check small primes first
    small_primes = list_small_primes(min(10000, limit))
    
    for p in small_primes:
        if p > limit:
            break
        if n % p == 0:
            q = n // p
            return (p, q)
    
    # Continue with odd numbers if needed
    start = small_primes[-1] + 2 if small_primes else 3
    for p in range(start, limit, 2):
        if n % p == 0:
            q = n // p
            return (p, q)
    
    return None


def trial_division_timed(n: int, limit: Optional[int] = None) -> dict:
    """
    Factor n using trial division with timing information.
    
    Args:
        n: Number to factor
        limit: Maximum value to try
        
    Returns:
        Dictionary with factorization results and timing
    """
    start_time = time.time()
    result = trial_division(n, limit)
    elapsed = time.time() - start_time
    
    return {
        'n': n,
        'n_bits': n.bit_length(),
        'method': 'trial_division',
        'success': result is not None,
        'factors': result,
        'time_seconds': elapsed
    }


def fermats_factorization(n: int, max_iterations: int = 100000) -> Optional[Tuple[int, int]]:
    """
    Factor n using Fermat's factorization method.
    
    Efficient when n = p*q where p and q are close together.
    
    Method:
        If n = p*q and p ≈ q, then n ≈ a^2 where a ≈ (p+q)/2
        Look for a such that a^2 - n = b^2
        Then n = (a-b)(a+b)
    
    Args:
        n: Number to factor (must be odd)
        max_iterations: Maximum number of iterations
        
    Returns:
        Tuple (p, q) if factorization found, None otherwise
        
    Note:
        Very fast when |p - q| is small (close primes).
        Performance degrades as |p - q| increases.
    """
    if n % 2 == 0:
        return (2, n // 2)
    
    # Start with a = ceil(sqrt(n)) using exact integer sqrt to avoid float precision issues
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    b_squared = a * a - n
    
    for _ in range(max_iterations):
        # Check if b_squared is a perfect square using exact integer sqrt
        b = math.isqrt(b_squared)
        
        if b * b == b_squared:
            # Found factorization
            p = a - b
            q = a + b
            
            if p * q == n:
                return (p, q) if p < q else (q, p)
        
        # Try next a
        a += 1
        b_squared = a * a - n
    
    return None


def fermats_factorization_timed(n: int, max_iterations: int = 100000) -> dict:
    """
    Factor n using Fermat's method with timing information.
    
    Args:
        n: Number to factor
        max_iterations: Maximum iterations
        
    Returns:
        Dictionary with factorization results and timing
    """
    start_time = time.time()
    result = fermats_factorization(n, max_iterations)
    elapsed = time.time() - start_time
    
    return {
        'n': n,
        'n_bits': n.bit_length(),
        'method': 'fermats_factorization',
        'success': result is not None,
        'factors': result,
        'time_seconds': elapsed,
        'max_iterations': max_iterations
    }


def factor_rsa_modulus(n: int, strategy: str = 'auto', 
                       trial_limit: Optional[int] = None,
                       fermat_iterations: int = 100000) -> Optional[Tuple[int, int]]:
    """
    Factor RSA modulus using best available method.
    
    Args:
        n: RSA modulus to factor
        strategy: 'auto', 'trial', or 'fermat'
        trial_limit: Limit for trial division
        fermat_iterations: Max iterations for Fermat's method
        
    Returns:
        Tuple (p, q) if successful, None otherwise
    """
    if strategy == 'trial':
        return trial_division(n, trial_limit)
    elif strategy == 'fermat':
        return fermats_factorization(n, fermat_iterations)
    else:  # auto
        # Try trial division first (fast for small factors)
        result = trial_division(n, limit=1000000)
        if result:
            return result
        
        # Try Fermat's method (good for close primes)
        return fermats_factorization(n, fermat_iterations)


def attack_rsa_key(n: int, e: int, strategy: str = 'auto') -> Optional[dict]:
    """
    Attack RSA key by factoring modulus.
    
    If successful, computes the private key.
    
    Args:
        n: RSA modulus
        e: Public exponent
        strategy: Factorization strategy
        
    Returns:
        Dictionary with private key if successful, None otherwise
    """
    from core.math_utils import euler_phi, mod_inverse
    
    print(f"Attempting to factor {n.bit_length()}-bit modulus...")
    
    start_time = time.time()
    factors = factor_rsa_modulus(n, strategy)
    elapsed = time.time() - start_time
    
    if factors is None:
        print(f"Factorization failed after {elapsed:.2f} seconds")
        return None
    
    p, q = factors
    print(f"✓ Successfully factored in {elapsed:.2f} seconds!")
    print(f"  p = {p}")
    print(f"  q = {q}")
    
    # Compute private key
    phi_n = euler_phi(p, q)
    
    try:
        d = mod_inverse(e, phi_n)
        print(f"✓ Recovered private exponent d")
        
        return {
            'success': True,
            'p': p,
            'q': q,
            'd': d,
            'time_seconds': elapsed
        }
    except ValueError:
        print(f"✗ Could not compute private exponent (e not coprime to φ(n))")
        return None


def demonstrate_trial_division():
    """
    Demonstrate trial division attack.
    """
    print("\nTrial Division Attack")
    print("=" * 50)
    
    # Create a number with small factor
    n = 1009 * 1013  # Two small primes
    print(f"Target: n = {n} ({n.bit_length()} bits)")
    
    result = trial_division_timed(n)
    
    if result['success']:
        p, q = result['factors']
        print(f"✓ Success!")
        print(f"  Factors: {p} × {q}")
        print(f"  Time: {result['time_seconds']:.6f} seconds")
        print(f"  Verification: {p * q == n}")
    else:
        print(f"✗ Failed")


def demonstrate_fermats_method():
    """
    Demonstrate Fermat's factorization attack.
    """
    print("\nFermat's Factorization Attack")
    print("=" * 50)
    
    # Create close primes
    p = 1000000007
    q = 1000000009  # Very close to p
    n = p * q
    
    print(f"Target: n = {n} ({n.bit_length()} bits)")
    print(f"Actual factors: {p}, {q}")
    print(f"Difference: |p - q| = {abs(p - q)}")
    
    result = fermats_factorization_timed(n, max_iterations=100)
    
    if result['success']:
        p_found, q_found = result['factors']
        print(f"✓ Success!")
        print(f"  Found factors: {p_found} × {q_found}")
        print(f"  Time: {result['time_seconds']:.6f} seconds")
        print(f"  Verification: {p_found * q_found == n}")
    else:
        print(f"✗ Failed after {result['max_iterations']} iterations")


if __name__ == "__main__":
    print("Factorization Attacks Demo")
    print("=" * 60)
    
    demonstrate_trial_division()
    print()
    demonstrate_fermats_method()
    
    print("\n" + "=" * 60)
    print("These attacks show why proper prime selection is critical!")

