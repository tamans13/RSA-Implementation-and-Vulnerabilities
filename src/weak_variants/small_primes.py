"""
RSA with Small Primes

Demonstrates RSA with intentionally small prime numbers.
This is vulnerable to factorization attacks like trial division and Fermat's method.

WARNING: Never use small primes in production! This is for educational purposes only.
"""

import sys
from pathlib import Path
from typing import Tuple

sys.path.append(str(Path(__file__).parent.parent))

from core.key_generation import RSAKey, generate_keypair_with_primes
from core.rsa_standard import textbook_rsa_encrypt, textbook_rsa_decrypt
from utils.prime_generator import generate_small_primes, generate_close_primes


class SmallPrimesRSA:
    """
    RSA implementation with small primes for demonstrating factorization attacks.
    """
    
    def __init__(self, prime_bits: int = 128, close_primes: bool = False, gap_bits: int = 10):
        """
        Initialize RSA with small primes.
        
        Args:
            prime_bits: Bit length of primes (default 128, VERY WEAK!)
            close_primes: If True, generate primes that are close together
            gap_bits: If using close primes, approximate bit length of difference
        """
        self.prime_bits = prime_bits
        self.close_primes = close_primes
        self.gap_bits = gap_bits
        self.public_key = None
        self.private_key = None
        self.p = None
        self.q = None
    
    def generate_keypair(self, e: int = 65537) -> Tuple[RSAKey, RSAKey]:
        """
        Generate RSA keypair with small primes.
        
        Args:
            e: Public exponent (default 65537)
            
        Returns:
            Tuple of (public_key, private_key)
        """
        if self.close_primes:
            self.p, self.q = generate_close_primes(self.prime_bits, self.gap_bits)
        else:
            self.p, self.q = generate_small_primes(self.prime_bits)
        
        self.public_key, self.private_key = generate_keypair_with_primes(self.p, self.q, e)
        
        return self.public_key, self.private_key
    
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
        
        return textbook_rsa_decrypt(ciphertext, self.private_key.d, self.private_key.n)
    
    def get_parameters(self) -> dict:
        """
        Get RSA parameters for analysis.
        
        Returns:
            Dictionary with p, q, n, e, d
        """
        return {
            'p': self.p,
            'q': self.q,
            'n': self.public_key.n if self.public_key else None,
            'e': self.public_key.e if self.public_key else None,
            'd': self.private_key.d if self.private_key else None,
            'p_bits': self.p.bit_length() if self.p else None,
            'q_bits': self.q.bit_length() if self.q else None,
            'n_bits': self.public_key.n.bit_length() if self.public_key else None,
            'close_primes': self.close_primes,
            'prime_difference': abs(self.p - self.q) if self.p and self.q else None
        }


def demonstrate_small_primes(bits: int = 64):
    """
    Demonstrate RSA with very small primes.
    
    Args:
        bits: Bit length of primes (default 64)
    """
    print(f"\nRSA with Small Primes ({bits}-bit)")
    print("=" * 50)
    
    rsa = SmallPrimesRSA(prime_bits=bits)
    public, private = rsa.generate_keypair()
    
    params = rsa.get_parameters()
    print(f"Prime p: {params['p']}")
    print(f"Prime q: {params['q']}")
    print(f"Modulus n: {params['n']}")
    print(f"Modulus bits: {params['n_bits']}")
    
    # Test encryption/decryption
    message = 42
    print(f"\nOriginal message: {message}")
    
    ciphertext = rsa.encrypt(message)
    print(f"Ciphertext: {ciphertext}")
    
    decrypted = rsa.decrypt(ciphertext)
    print(f"Decrypted: {decrypted}")
    print(f"Success: {message == decrypted}")
    
    return rsa


def demonstrate_close_primes(bits: int = 128, gap_bits: int = 10):
    """
    Demonstrate RSA with close primes (vulnerable to Fermat's attack).
    
    Args:
        bits: Bit length of primes
        gap_bits: Bit length of difference between primes
    """
    print(f"\nRSA with Close Primes ({bits}-bit, gap ~{gap_bits} bits)")
    print("=" * 50)
    
    rsa = SmallPrimesRSA(prime_bits=bits, close_primes=True, gap_bits=gap_bits)
    public, private = rsa.generate_keypair()
    
    params = rsa.get_parameters()
    print(f"Prime p: {params['p']}")
    print(f"Prime q: {params['q']}")
    print(f"Difference |p-q|: {params['prime_difference']}")
    print(f"Difference bits: {params['prime_difference'].bit_length()}")
    print(f"Modulus n: {params['n']}")
    print(f"Modulus bits: {params['n_bits']}")
    
    # Calculate statistics
    avg = (params['p'] + params['q']) // 2
    diff_percent = (params['prime_difference'] * 100) / avg
    print(f"Difference as % of average: {diff_percent:.6f}%")
    
    # Test encryption/decryption
    message = 12345
    print(f"\nOriginal message: {message}")
    
    ciphertext = rsa.encrypt(message)
    print(f"Ciphertext: {ciphertext}")
    
    decrypted = rsa.decrypt(ciphertext)
    print(f"Decrypted: {decrypted}")
    print(f"Success: {message == decrypted}")
    
    return rsa


if __name__ == "__main__":
    print("Small Primes RSA Demo")
    print("=" * 60)
    print("WARNING: These are intentionally weak for educational purposes!")
    print("=" * 60)
    
    # Demo 1: Very small primes
    rsa1 = demonstrate_small_primes(bits=64)
    
    # Demo 2: Close primes
    rsa2 = demonstrate_close_primes(bits=128, gap_bits=10)
    
    print("\n" + "=" * 60)
    print("These weak keys are vulnerable to factorization attacks!")

