"""
RSA with Small Private Exponent (d)

Demonstrates RSA with small private exponent d, which is vulnerable to
Wiener's attack using continued fractions.

When d < N^0.25, the attack can efficiently recover d from the public key.

WARNING: Never use small d! For educational purposes only.
"""

import sys
from pathlib import Path
from typing import Tuple

sys.path.append(str(Path(__file__).parent.parent))

from core.key_generation import RSAKey, generate_weak_d_keypair
from core.rsa_standard import textbook_rsa_encrypt, textbook_rsa_decrypt


class SmallDRSA:
    """
    RSA implementation with small private exponent.
    
    Vulnerable to Wiener's continued fractions attack when d < N^0.25.
    """
    
    def __init__(self, bits: int = 1024, d_bits_ratio: float = 0.25):
        """
        Initialize RSA with small d.
        
        Args:
            bits: Bit length for each prime
            d_bits_ratio: Ratio of d's bit length to n's (default 0.25 for vulnerability)
        """
        self.bits = bits
        self.d_bits_ratio = d_bits_ratio
        self.public_key = None
        self.private_key = None
    
    def generate_keypair(self) -> Tuple[RSAKey, RSAKey]:
        """
        Generate RSA keypair with small d.
        
        Returns:
            Tuple of (public_key, private_key)
        """
        self.public_key, self.private_key = generate_weak_d_keypair(
            self.bits, self.d_bits_ratio
        )
        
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
    
    def is_vulnerable_to_wiener(self) -> bool:
        """
        Check if private key is vulnerable to Wiener's attack.
        
        Vulnerable when d < N^0.25, or approximately when
        d_bits < 0.25 * n_bits.
        
        Returns:
            True if vulnerable, False otherwise
        """
        if self.private_key is None:
            return False
        
        threshold = 0.25 * self.public_key.n.bit_length()
        return self.private_key.d.bit_length() < threshold
    
    def get_parameters(self) -> dict:
        """
        Get RSA parameters.
        
        Returns:
            Dictionary with n, e, d, and vulnerability info
        """
        result = {
            'n': self.public_key.n if self.public_key else None,
            'e': self.public_key.e if self.public_key else None,
            'd': self.private_key.d if self.private_key else None,
            'n_bits': self.public_key.n.bit_length() if self.public_key else None,
            'e_bits': self.public_key.e.bit_length() if self.public_key else None,
            'd_bits': self.private_key.d.bit_length() if self.private_key else None,
        }
        
        if self.private_key:
            result['d_to_n_ratio'] = (
                self.private_key.d.bit_length() / self.public_key.n.bit_length()
            )
            result['vulnerable_to_wiener'] = self.is_vulnerable_to_wiener()
        
        return result


def demonstrate_small_d():
    """
    Demonstrate RSA with small private exponent.
    """
    print("\nRSA with Small Private Exponent (d)")
    print("=" * 50)
    
    # Generate with small d (vulnerable)
    rsa = SmallDRSA(bits=1024, d_bits_ratio=0.20)
    public, private = rsa.generate_keypair()
    
    params = rsa.get_parameters()
    print(f"Modulus bits: {params['n_bits']}")
    print(f"Public exponent (e) bits: {params['e_bits']}")
    print(f"Private exponent (d) bits: {params['d_bits']}")
    print(f"d/n bit ratio: {params['d_to_n_ratio']:.4f}")
    
    # Check vulnerability
    print(f"\nVulnerable to Wiener's attack: {params['vulnerable_to_wiener']}")
    if params['vulnerable_to_wiener']:
        print("  ✗ d < N^0.25 - INSECURE!")
    else:
        print("  ✓ d >= N^0.25 - more secure")
    
    # Test encryption/decryption
    message = 98765
    print(f"\nOriginal message: {message}")
    
    ciphertext = rsa.encrypt(message)
    print(f"Ciphertext: {ciphertext}")
    
    decrypted = rsa.decrypt(ciphertext)
    print(f"Decrypted: {decrypted}")
    print(f"Success: {message == decrypted}")
    
    # Show comparison with different d sizes
    print("\n" + "-" * 50)
    print("Comparison of d sizes:")
    
    ratios = [0.15, 0.20, 0.25, 0.30]
    for ratio in ratios:
        rsa_test = SmallDRSA(bits=512, d_bits_ratio=ratio)
        try:
            pub, priv = rsa_test.generate_keypair()
            p = rsa_test.get_parameters()
            vuln = "VULNERABLE" if p['vulnerable_to_wiener'] else "SAFER"
            print(f"  d/n ratio {ratio:.2f}: d has {p['d_bits']} bits - {vuln}")
        except ValueError as e:
            print(f"  d/n ratio {ratio:.2f}: Failed to generate")
    
    return rsa


def compare_d_sizes():
    """
    Compare RSA security with different d sizes.
    """
    print("\n" + "=" * 50)
    print("Security Analysis: Effect of d Size")
    print("=" * 50)
    
    print("\nWiener's Attack Threshold: d < N^0.25")
    print("For 2048-bit N: d must be < 512 bits to be vulnerable")
    print("For 1024-bit N: d must be < 256 bits to be vulnerable")
    
    print("\nRecommended: d should have similar bit length as N")
    print("Standard RSA: d typically has ~same bits as N")


if __name__ == "__main__":
    print("Small d RSA Demo")
    print("=" * 60)
    print("WARNING: Small d is vulnerable to Wiener's attack!")
    print("=" * 60)
    
    rsa = demonstrate_small_d()
    compare_d_sizes()
    
    print("\n" + "=" * 60)
    print("Always use properly sized private exponents!")

