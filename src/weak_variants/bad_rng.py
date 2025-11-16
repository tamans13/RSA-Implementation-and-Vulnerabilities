"""
RSA with Bad Random Number Generator

Demonstrates RSA with flawed random number generation:
1. Duplicate prime generation (same p and q)
2. Low entropy primes (most bits fixed, only few bits random)

WARNING: Never use weak RNG in production! This is for educational purposes only.
"""

import sys
import random
from pathlib import Path
from typing import Tuple

sys.path.append(str(Path(__file__).parent.parent))

from core.key_generation import RSAKey
from core.math_utils import is_prime, gcd, mod_inverse, euler_phi
from core.rsa_standard import textbook_rsa_encrypt, textbook_rsa_decrypt


def generate_low_entropy_prime(bits: int, random_bits: int = 10) -> int:
    """
    Generate a prime with low entropy.
    
    Most bits are fixed (hardcoded), only the last few bits are random.
    This severely limits the keyspace and makes brute force attacks feasible.
    
    Args:
        bits: Total bit length of the prime
        random_bits: Number of random bits (rest are fixed)
        
    Returns:
        A prime number with low entropy
        
    Note:
        With only random_bits random, there are only 2^random_bits possible
        primes to try, making exhaustive search trivial.
    """
    if random_bits >= bits - 1:
        raise ValueError("random_bits must be less than bits-1")
    
    # Create a base number with the MSB set (to ensure correct bit length)
    # and all zeros in the random bit positions
    base = 1 << (bits - 1)  # MSB set
    
    # Set some additional bits to create a reasonable starting point
    # We'll set bits at regular intervals to avoid all zeros
    for i in range(random_bits, bits - 1, 8):
        base |= (1 << i)
    
    # Clear the last random_bits to make room for the random suffix
    mask = (1 << random_bits) - 1
    base = base & ~mask
    
    # Now try random suffixes until we get a prime
    max_attempts = 2 ** (random_bits + 8)  # Try many more times
    attempts = 0
    
    while attempts < max_attempts:
        # Generate random suffix (only the last random_bits bits)
        random_suffix = random.getrandbits(random_bits)
        random_suffix |= 1  # Ensure odd (LSB = 1)
        
        # Combine base with random suffix
        candidate = base | random_suffix
        
        # Verify we have the right bit length
        if candidate.bit_length() == bits and is_prime(candidate):
            return candidate
        
        attempts += 1
    
    raise ValueError(f"Could not find prime with {random_bits} random bits after {attempts} attempts")


class BadRNGRSA:
    """
    RSA implementation with bad random number generation for demonstrating RNG attacks.
    """
    
    def __init__(self, scenario: str = "duplicate", bits: int = 1024, random_bits: int = 10):
        """
        Initialize RSA with bad RNG.
        
        Args:
            scenario: Type of bad RNG
                     "duplicate" - same p and q
                     "low_entropy" - low entropy primes
            bits: Bit length of primes
            random_bits: For low_entropy, number of random bits
        """
        if scenario not in ["duplicate", "low_entropy"]:
            raise ValueError("scenario must be 'duplicate' or 'low_entropy'")
        
        self.scenario = scenario
        self.bits = bits
        self.random_bits = random_bits
        self.public_key = None
        self.private_key = None
        self.p = None
        self.q = None
    
    def generate_keypair_duplicate(self, e: int = 65537) -> Tuple[RSAKey, RSAKey]:
        """
        Generate RSA keypair with duplicate primes (p = q).
        
        This is a catastrophic RNG failure where the same prime is used twice.
        n = p * q = p * p = p^2, so n is a perfect square and easily factored.
        
        Args:
            e: Public exponent (default 65537)
            
        Returns:
            Tuple of (public_key, private_key)
        """
        # Generate just one prime and use it twice
        from utils.prime_generator import generate_prime
        self.p = generate_prime(self.bits)
        self.q = self.p  # CRITICAL FLAW: same prime!
        
        # Compute n = p^2
        n = self.p * self.q
        
        # For p = q, φ(n) = φ(p^2) = p * (p - 1)
        phi_n = self.p * (self.p - 1)
        
        # Compute d
        d = mod_inverse(e, phi_n)
        
        self.public_key = RSAKey(n=n, e=e)
        self.private_key = RSAKey(n=n, e=e, d=d, p=self.p, q=self.q)
        
        return self.public_key, self.private_key
    
    def generate_keypair_low_entropy(self, e: int = 65537) -> Tuple[RSAKey, RSAKey]:
        """
        Generate RSA keypair with low entropy primes.
        
        Most bits are hardcoded, only the last few bits are random.
        This makes the keyspace tiny and vulnerable to exhaustive search.
        
        Args:
            e: Public exponent (default 65537)
            
        Returns:
            Tuple of (public_key, private_key)
        """
        # Generate two low entropy primes
        self.p = generate_low_entropy_prime(self.bits, self.random_bits)
        self.q = generate_low_entropy_prime(self.bits, self.random_bits)
        
        # Ensure p != q (very unlikely with low entropy, but check anyway)
        while self.q == self.p:
            self.q = generate_low_entropy_prime(self.bits, self.random_bits)
        
        # Standard RSA key generation
        n = self.p * self.q
        phi_n = euler_phi(self.p, self.q)
        d = mod_inverse(e, phi_n)
        
        self.public_key = RSAKey(n=n, e=e)
        self.private_key = RSAKey(n=n, e=e, d=d, p=self.p, q=self.q)
        
        return self.public_key, self.private_key
    
    def generate_keypair(self, e: int = 65537) -> Tuple[RSAKey, RSAKey]:
        """
        Generate RSA keypair based on the selected scenario.
        
        Args:
            e: Public exponent (default 65537)
            
        Returns:
            Tuple of (public_key, private_key)
        """
        if self.scenario == "duplicate":
            return self.generate_keypair_duplicate(e)
        else:  # low_entropy
            return self.generate_keypair_low_entropy(e)
    
    def encrypt(self, message: int) -> int:
        """
        Encrypt message (textbook RSA).
        
        Args:
            message: Plaintext as integer
            
        Returns:
            Ciphertext as integer
        """
        if self.public_key is None:
            raise ValueError("Must generate keypair first")
        
        return textbook_rsa_encrypt(message, self.public_key.e, self.public_key.n)
    
    def decrypt(self, ciphertext: int) -> int:
        """
        Decrypt ciphertext.
        
        Args:
            ciphertext: Ciphertext as integer
            
        Returns:
            Plaintext as integer
        """
        if self.private_key is None:
            raise ValueError("Must generate keypair first")
        
        assert self.private_key.d is not None
        return textbook_rsa_decrypt(ciphertext, self.private_key.d, self.private_key.n)
    
    def get_public_key(self) -> RSAKey:
        """Get the public key"""
        if self.public_key is None:
            raise ValueError("Must generate keypair first")
        return self.public_key
    
    def get_private_key(self) -> RSAKey:
        """Get the private key"""
        if self.private_key is None:
            raise ValueError("Must generate keypair first")
        return self.private_key
