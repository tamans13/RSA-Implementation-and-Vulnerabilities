"""
Attacks on Bad RNG in RSA

Demonstrates attacks on RSA keys generated with flawed random number generators:
1. Perfect square attack for duplicate primes (p = q)
2. Exhaustive search for low entropy primes
"""

import math
import sys
from pathlib import Path
from typing import Optional, Tuple

sys.path.append(str(Path(__file__).parent.parent))

from core.math_utils import is_prime


def perfect_square_attack(n: int) -> Optional[int]:
    """
    Attack RSA when n = p^2 (duplicate primes).
    
    If p = q, then n = p * p = p^2, which is a perfect square.
    We can simply compute sqrt(n) to recover p.
    
    Args:
        n: RSA modulus
        
    Returns:
        The prime p if n is a perfect square, None otherwise
        
    Example:
        >>> n = 10403^2  # p = q = 10403
        >>> perfect_square_attack(n)
        10403
    """
    # Check if n is a perfect square
    sqrt_n = math.isqrt(n)
    
    if sqrt_n * sqrt_n == n:
        # Verify it's actually prime (should be for RSA)
        if is_prime(sqrt_n):
            return sqrt_n
    
    return None


def low_entropy_exhaustive_search(n: int, bits: int, random_bits: int = 10) -> Optional[Tuple[int, int]]:
    """
    Attack RSA with low entropy primes using exhaustive search.
    
    If primes have only random_bits of randomness, we can try all
    2^random_bits possible values for the random suffix with each
    possible fixed prefix.
    
    Args:
        n: RSA modulus
        bits: Bit length of each prime
        random_bits: Number of random bits in each prime
        
    Returns:
        Tuple of (p, q) if found, None otherwise
        
    Note:
        This is only feasible when random_bits is small (e.g., <= 20).
        With random_bits=10, we only need to try ~2^10 = 1024 values.
    """
    # Build the same base pattern used in generation
    base = 1 << (bits - 1)  # MSB set
    
    # Set bits at regular intervals
    for i in range(random_bits, bits - 1, 8):
        base |= (1 << i)
    
    # Clear the last random_bits to make room for suffix
    mask = (1 << random_bits) - 1
    base = base & ~mask
    
    # Try all possible random suffixes
    max_suffix = 1 << random_bits
    
    for suffix in range(max_suffix):
        # Ensure odd
        candidate_suffix = suffix | 1
        
        # Combine with base
        candidate = base | candidate_suffix
        
        # Check if this divides n
        if candidate.bit_length() == bits and n % candidate == 0:
            p = candidate
            q = n // p
            
            # Verify both are prime
            if is_prime(p) and is_prime(q):
                return (p, q)
    
    return None


def demonstrate_perfect_square_attack(n: int) -> dict:
    """
    Demonstrate the perfect square attack on duplicate primes.
    
    Args:
        n: RSA modulus (assumed to be p^2)
        
    Returns:
        Dictionary with attack results
    """
    import time
    
    print("\n" + "="*70)
    print("ATTACK: Perfect Square Detection (Duplicate Primes)")
    print("="*70)
    
    print(f"\nTarget modulus n: {n}")
    print(f"Bit length: {n.bit_length()} bits")
    
    print("\nAttempting to factor n by computing sqrt(n)...")
    
    start_time = time.time()
    p = perfect_square_attack(n)
    elapsed = time.time() - start_time
    
    if p is not None:
        print(f"\n✓ ATTACK SUCCESSFUL! (in {elapsed:.6f} seconds)")
        print(f"\nFactorization:")
        print(f"  p = {p}")
        print(f"  q = {p} (duplicate!)")
        print(f"  n = p × q = {p} × {p} = {n}")
        
        # Verify
        assert p * p == n, "Factorization verification failed"
        print(f"\n✓ Verification: p² = n")
        
        return {
            "success": True,
            "p": p,
            "q": p,
            "time": elapsed
        }
    else:
        print(f"\n✗ ATTACK FAILED (in {elapsed:.6f} seconds)")
        print("n is not a perfect square")
        
        return {
            "success": False,
            "time": elapsed
        }


def demonstrate_low_entropy_attack(n: int, bits: int, random_bits: int = 10) -> dict:
    """
    Demonstrate exhaustive search attack on low entropy primes.
    
    Args:
        n: RSA modulus
        bits: Bit length of each prime
        random_bits: Number of random bits in each prime
        
    Returns:
        Dictionary with attack results
    """
    import time
    
    print("\n" + "="*70)
    print("ATTACK: Exhaustive Search on Low Entropy Primes")
    print("="*70)
    
    print(f"\nTarget modulus n: {n}")
    print(f"Bit length: {n.bit_length()} bits")
    print(f"Prime bit length: {bits} bits")
    print(f"Random bits per prime: {random_bits} bits")
    
    max_attempts = 1 << random_bits
    print(f"\nKeyspace size: ~2^{random_bits} = {max_attempts} possible values")
    print(f"Attempting exhaustive search...")
    
    start_time = time.time()
    result = low_entropy_exhaustive_search(n, bits, random_bits)
    elapsed = time.time() - start_time
    
    if result is not None:
        p, q = result
        print(f"\n✓ ATTACK SUCCESSFUL! (in {elapsed:.6f} seconds)")
        print(f"\nFactorization:")
        print(f"  p = {p}")
        print(f"  q = {q}")
        print(f"  n = p × q = {n}")
        
        # Verify
        assert p * q == n, "Factorization verification failed"
        print(f"\n✓ Verification: p × q = n")
        
        # Show the low entropy
        print(f"\nEntropy Analysis:")
        print(f"  p has only {random_bits} random bits (out of {bits} total)")
        print(f"  q has only {random_bits} random bits (out of {bits} total)")
        print(f"  Combined keyspace: 2^{random_bits * 2} = {1 << (random_bits * 2):,} (trivial!)")
        
        return {
            "success": True,
            "p": p,
            "q": q,
            "time": elapsed,
            "attempts": max_attempts
        }
    else:
        print(f"\n✗ ATTACK FAILED (in {elapsed:.6f} seconds)")
        print("Could not find factorization in expected keyspace")
        
        return {
            "success": False,
            "time": elapsed
        }
