"""
Prime Number Generator

Provides utilities for generating prime numbers of various sizes for RSA keys.
Includes both secure and intentionally weak prime generation for demonstration.
"""

import random
import sys
from pathlib import Path

# Add parent directory to path for imports
sys.path.append(str(Path(__file__).parent.parent))

from core.math_utils import is_prime, gcd


def generate_prime(bits: int, weak: bool = False) -> int:
    """
    Generate a random prime number with specified bit length.
    
    Args:
        bits: Desired bit length of the prime
        weak: If True, use weaker randomness (for demonstration only)
        
    Returns:
        A prime number with the specified bit length
        
    Note:
        The generated prime will have exactly 'bits' bits, meaning
        2^(bits-1) <= prime < 2^bits
        
    Example:
        >>> p = generate_prime(512)
        >>> p.bit_length()
        512
    """
    while True:
        # Generate random odd number with correct bit length
        # Set MSB and LSB to ensure correct bit length and odd number
        num = random.getrandbits(bits)
        num |= (1 << (bits - 1))  # Set MSB to ensure bit length
        num |= 1  # Set LSB to ensure odd
        
        if is_prime(num):
            return num


def generate_prime_range(min_val: int, max_val: int) -> int:
    """
    Generate a prime within a specified range.
    
    Useful for creating weak RSA keys with small primes.
    
    Args:
        min_val: Minimum value (inclusive)
        max_val: Maximum value (exclusive)
        
    Returns:
        A prime number in the range [min_val, max_val)
        
    Raises:
        ValueError: If no prime exists in the range after many attempts
    """
    attempts = 0
    max_attempts = (max_val - min_val) * 10
    
    while attempts < max_attempts:
        num = random.randrange(min_val, max_val)
        if num % 2 == 0:
            num += 1
        
        if is_prime(num):
            return num
        
        attempts += 1
    
    raise ValueError(f"Could not find prime in range [{min_val}, {max_val}) after {max_attempts} attempts")


def generate_close_primes(bits: int, gap_bits: int = 10) -> tuple:
    """
    Generate two primes that are close together (vulnerable to Fermat's factorization).
    
    Args:
        bits: Bit length of each prime
        gap_bits: Approximate bit length of the difference (smaller = more vulnerable)
        
    Returns:
        Tuple of (p, q) where p and q are close primes
        
    Note:
        This creates intentionally weak keys for demonstration purposes.
        When |p - q| is small, Fermat's factorization attack is efficient.
    """
    # Generate first prime
    p = generate_prime(bits)
    
    # Calculate gap (small difference)
    gap = random.getrandbits(gap_bits)
    
    # Search for second prime near p
    q_candidate = p + gap
    if q_candidate % 2 == 0:
        q_candidate += 1
    
    # Find next prime after p + gap
    attempts = 0
    max_attempts = 10000
    
    while attempts < max_attempts:
        if is_prime(q_candidate) and q_candidate != p:
            return (p, q_candidate) if p < q_candidate else (q_candidate, p)
        q_candidate += 2
        attempts += 1
    
    # Fallback: generate normally if close primes not found quickly
    q = generate_prime(bits)
    while q == p:
        q = generate_prime(bits)
    
    return (p, q)


def generate_small_primes(max_bits: int = 128) -> tuple:
    """
    Generate small primes for demonstrating factorization attacks.
    
    Args:
        max_bits: Maximum bit length (default 128, which is very weak)
        
    Returns:
        Tuple of (p, q) small primes
        
    Warning:
        These are intentionally insecure for educational purposes!
    """
    p = generate_prime(max_bits)
    q = generate_prime(max_bits)
    
    # Ensure p != q
    while q == p:
        q = generate_prime(max_bits)
    
    return (p, q)


def get_safe_prime_pair(bits: int) -> tuple:
    """
    Generate a pair of safe primes for more secure RSA.
    
    A safe prime p is a prime where (p-1)/2 is also prime.
    This provides additional security properties.
    
    Args:
        bits: Bit length of each prime
        
    Returns:
        Tuple of (p, q) where both are safe primes
        
    Note:
        Safe prime generation is slower than regular prime generation.
    """
    def is_safe_prime(p):
        """Check if p is a safe prime (p and (p-1)/2 are both prime)"""
        if not is_prime(p):
            return False
        return is_prime((p - 1) // 2)
    
    # Generate first safe prime
    p = None
    while p is None:
        candidate = generate_prime(bits)
        if is_safe_prime(candidate):
            p = candidate
    
    # Generate second safe prime
    q = None
    while q is None:
        candidate = generate_prime(bits)
        if is_safe_prime(candidate) and candidate != p:
            q = candidate
    
    return (p, q)


def list_small_primes(limit: int = 1000) -> list:
    """
    Generate list of all primes up to limit using Sieve of Eratosthenes.
    
    Useful for trial division factorization attacks.
    
    Args:
        limit: Upper bound for primes
        
    Returns:
        List of all primes up to limit
    """
    if limit < 2:
        return []
    
    # Sieve of Eratosthenes
    sieve = [True] * (limit + 1)
    sieve[0] = sieve[1] = False
    
    for i in range(2, int(limit**0.5) + 1):
        if sieve[i]:
            for j in range(i*i, limit + 1, i):
                sieve[j] = False
    
    return [i for i in range(2, limit + 1) if sieve[i]]


def generate_prime_with_small_factors(bits: int, small_factor_bits: int = 20) -> int:
    """
    Generate a composite number with a small prime factor (for attack demos).
    
    Args:
        bits: Total bit length of the composite
        small_factor_bits: Bit length of the small factor
        
    Returns:
        A composite number with a small prime factor
    """
    small_prime = generate_prime(small_factor_bits)
    
    # Calculate required bit length for other factor
    remaining_bits = bits - small_factor_bits
    large_prime = generate_prime(remaining_bits)
    
    return small_prime * large_prime


if __name__ == "__main__":
    print("Prime Generator Demo")
    print("=" * 50)
    
    # Generate standard prime
    print("\n1. Standard 256-bit prime:")
    p = generate_prime(256)
    print(f"   Prime: {p}")
    print(f"   Bit length: {p.bit_length()}")
    print(f"   Is prime: {is_prime(p)}")
    
    # Generate small primes
    print("\n2. Small primes (128-bit) - WEAK!")
    p, q = generate_small_primes(128)
    print(f"   p: {p}")
    print(f"   q: {q}")
    print(f"   n = p*q: {p*q}")
    print(f"   n bit length: {(p*q).bit_length()}")
    
    # Generate close primes
    print("\n3. Close primes (vulnerable to Fermat's attack):")
    p, q = generate_close_primes(128, gap_bits=10)
    print(f"   p: {p}")
    print(f"   q: {q}")
    print(f"   |p - q|: {abs(p - q)}")
    print(f"   Difference bit length: {abs(p - q).bit_length()}")
    
    # List small primes
    print("\n4. First 20 primes:")
    small_primes = list_small_primes(100)
    print(f"   {small_primes[:20]}")
    
    print("\n" + "=" * 50)
    print("Generation complete!")

