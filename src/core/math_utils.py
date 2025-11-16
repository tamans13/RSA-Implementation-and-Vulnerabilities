"""
Math Utilities for RSA Cryptography

This module provides essential number theory functions for RSA implementation:
- GCD and extended GCD (Euclidean algorithm)
- Modular multiplicative inverse
- Primality testing (Miller-Rabin)
- Large integer arithmetic operations
"""

import random
from typing import Tuple


def gcd(a: int, b: int) -> int:
    """
    Compute the greatest common divisor using Euclidean algorithm.
    
    Args:
        a: First integer
        b: Second integer
        
    Returns:
        GCD of a and b
        
    Example:
        >>> gcd(48, 18)
        6
    """
    while b != 0:
        a, b = b, a % b
    return abs(a)


def extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
    """
    Extended Euclidean algorithm.
    
    Returns gcd(a, b) and coefficients x, y such that:
        a*x + b*y = gcd(a, b)
    
    Args:
        a: First integer
        b: Second integer
        
    Returns:
        Tuple (gcd, x, y) where gcd = a*x + b*y
        
    Example:
        >>> extended_gcd(30, 20)
        (10, 1, -1)  # 30*1 + 20*(-1) = 10
    """
    if b == 0:
        return a, 1, 0
    
    gcd_val, x1, y1 = extended_gcd(b, a % b)
    x = y1
    y = x1 - (a // b) * y1
    
    return gcd_val, x, y


def mod_inverse(a: int, m: int) -> int:
    """
    Compute modular multiplicative inverse of a modulo m.
    
    Returns x such that (a * x) % m = 1
    Raises ValueError if inverse doesn't exist (gcd(a, m) != 1)
    
    Args:
        a: Integer to find inverse of
        m: Modulus
        
    Returns:
        Modular inverse of a modulo m
        
    Raises:
        ValueError: If gcd(a, m) != 1 (inverse doesn't exist)
        
    Example:
        >>> mod_inverse(3, 11)
        4  # (3 * 4) % 11 = 1
    """
    gcd_val, x, _ = extended_gcd(a, m)
    
    if gcd_val != 1:
        raise ValueError(f"Modular inverse does not exist: gcd({a}, {m}) = {gcd_val}")
    
    # Ensure positive result
    return x % m


def is_prime(n: int, k: int = 40) -> bool:
    """
    Miller-Rabin primality test.
    
    Probabilistic test with error probability at most 4^(-k).
    With k=40, error probability is negligibly small.
    
    Args:
        n: Integer to test for primality
        k: Number of rounds (higher = more accurate, default=40)
        
    Returns:
        True if n is probably prime, False if composite
        
    Note:
        - Returns False for n < 2
        - Returns True for n = 2, 3
        - Uses deterministic checks for small primes
        
    Example:
        >>> is_prime(17)
        True
        >>> is_prime(18)
        False
    """
    # Handle small cases
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False
    
    # Small primes check for efficiency
    small_primes = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]
    if n in small_primes:
        return True
    for prime in small_primes:
        if n % prime == 0:
            return False
    
    # Write n-1 as 2^r * d where d is odd
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    
    # Miller-Rabin test
    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)  # a^d mod n
        
        if x == 1 or x == n - 1:
            continue
        
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False  # Composite
    
    return True  # Probably prime


def lcm(a: int, b: int) -> int:
    """
    Compute least common multiple.
    
    Args:
        a: First integer
        b: Second integer
        
    Returns:
        LCM of a and b
        
    Example:
        >>> lcm(12, 18)
        36
    """
    return abs(a * b) // gcd(a, b)


def euler_phi(p: int, q: int) -> int:
    """
    Compute Euler's totient function for n = p*q where p, q are prime.
    
    For RSA: φ(n) = (p-1)(q-1)
    
    Args:
        p: First prime
        q: Second prime
        
    Returns:
        φ(n) = (p-1)(q-1)
    """
    return (p - 1) * (q - 1)


def is_coprime(a: int, b: int) -> bool:
    """
    Check if two integers are coprime (gcd = 1).
    
    Args:
        a: First integer
        b: Second integer
        
    Returns:
        True if gcd(a, b) = 1, False otherwise
    """
    return gcd(a, b) == 1


def carmichael_lambda(p: int, q: int) -> int:
    """
    Compute Carmichael's totient function for n = p*q where p, q are prime.
    
    λ(n) = lcm(p-1, q-1)
    
    This is an alternative to Euler's phi and sometimes provides smaller values.
    
    Args:
        p: First prime
        q: Second prime
        
    Returns:
        λ(n) = lcm(p-1, q-1)
    """
    return lcm(p - 1, q - 1)


if __name__ == "__main__":
    # Quick tests
    print("Math Utils Demo")
    print("=" * 50)
    
    # GCD test
    print(f"\ngcd(48, 18) = {gcd(48, 18)}")
    
    # Extended GCD test
    g, x, y = extended_gcd(30, 20)
    print(f"\nextended_gcd(30, 20) = ({g}, {x}, {y})")
    print(f"Verification: 30*{x} + 20*{y} = {30*x + 20*y}")
    
    # Modular inverse test
    inv = mod_inverse(3, 11)
    print(f"\nmod_inverse(3, 11) = {inv}")
    print(f"Verification: (3 * {inv}) % 11 = {(3 * inv) % 11}")
    
    # Primality test
    test_numbers = [17, 18, 97, 100, 1009]
    print("\nPrimality tests:")
    for n in test_numbers:
        print(f"  is_prime({n}) = {is_prime(n)}")
    
    # Euler phi
    p, q = 61, 53
    phi = euler_phi(p, q)
    print(f"\nFor p={p}, q={q}:")
    print(f"  φ(n) = {phi}")
    print(f"  λ(n) = {carmichael_lambda(p, q)}")

