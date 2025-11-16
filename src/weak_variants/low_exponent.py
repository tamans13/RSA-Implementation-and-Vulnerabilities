"""
RSA with Low Public Exponent (e=3)

Demonstrates RSA with e=3, which is vulnerable to:
1. Low exponent attack: When m^3 < n, ciphertext can be directly cube-rooted
2. Broadcast attack: Same message sent to multiple recipients
3. Related message attacks

WARNING: Never use e=3 without proper padding! For educational purposes only.
"""

import sys
from pathlib import Path
from typing import Tuple

sys.path.append(str(Path(__file__).parent.parent))

from core.key_generation import RSAKey, generate_keypair_low_e
from core.rsa_standard import textbook_rsa_encrypt, textbook_rsa_decrypt


class LowExponentRSA:
    """
    RSA implementation with low public exponent (e=3).
    
    Vulnerable to low exponent attacks when messages are small
    and no padding is used.
    """
    
    def __init__(self, bits: int = 1024, e: int = 3):
        """
        Initialize RSA with low exponent.
        
        Args:
            bits: Bit length for each prime (default 1024)
            e: Public exponent (default 3)
        """
        if e not in [3, 5, 7]:
            print(f"Warning: e={e} is not typically considered 'low'. Use 3, 5, or 7.")
        
        self.bits = bits
        self.e = e
        self.public_key = None
        self.private_key = None
    
    def generate_keypair(self) -> Tuple[RSAKey, RSAKey]:
        """
        Generate RSA keypair with low exponent.
        
        Returns:
            Tuple of (public_key, private_key)
        """
        self.public_key, self.private_key = generate_keypair_low_e(self.bits, self.e)
        return self.public_key, self.private_key
    
    def encrypt(self, message: int) -> int:
        """
        Encrypt message (textbook RSA, no padding).
        
        Args:
            message: Plaintext as integer
            
        Returns:
            Ciphertext as integer
            
        Warning:
            Using textbook RSA without padding is insecure!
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
    
    def is_vulnerable_message(self, message: int) -> bool:
        """
        Check if a message is vulnerable to low exponent attack.
        
        A message is vulnerable if m^e < n (no modular reduction occurs).
        
        Args:
            message: Plaintext message
            
        Returns:
            True if vulnerable, False otherwise
        """
        if self.public_key is None:
            raise ValueError("Must generate keypair first")
        
        return pow(message, self.e) < self.public_key.n
    
    def get_parameters(self) -> dict:
        """
        Get RSA parameters.
        
        Returns:
            Dictionary with n, e, d, and other info
        """
        return {
            'n': self.public_key.n if self.public_key else None,
            'e': self.e,
            'd': self.private_key.d if self.private_key else None,
            'n_bits': self.public_key.n.bit_length() if self.public_key else None,
            'e_bits': self.e.bit_length(),
        }


def create_vulnerable_scenario(bits: int = 1024):
    """
    Create a scenario vulnerable to low exponent attack.
    
    Args:
        bits: Bit length for RSA keys
        
    Returns:
        Tuple of (rsa, small_message, ciphertext)
    """
    rsa = LowExponentRSA(bits=bits, e=3)
    rsa.generate_keypair()
    
    # Create a small message that satisfies m^3 < n
    # For e=3, we need m < n^(1/3)
    # Use a message with approximately n_bits/3 bits
    max_message_bits = rsa.public_key.n.bit_length() // 3 - 1
    
    # Use a small message (e.g., ASCII text converted to number)
    message = int.from_bytes(b"Hi!", byteorder='big')  # Very small message
    
    # Verify it's vulnerable
    assert rsa.is_vulnerable_message(message), "Message not vulnerable to attack"
    
    ciphertext = rsa.encrypt(message)
    
    return rsa, message, ciphertext


def demonstrate_low_exponent():
    """
    Demonstrate RSA with e=3.
    """
    print("\nRSA with Low Exponent (e=3)")
    print("=" * 50)
    
    rsa = LowExponentRSA(bits=1024, e=3)
    public, private = rsa.generate_keypair()
    
    params = rsa.get_parameters()
    print(f"Modulus bits: {params['n_bits']}")
    print(f"Public exponent (e): {params['e']}")
    print(f"Private exponent (d) bits: {params['d'].bit_length()}")
    
    # Test with small message (vulnerable)
    small_message = int.from_bytes(b"Hi!", byteorder='big')
    print(f"\nSmall message: {small_message}")
    print(f"Message bytes: {small_message.to_bytes((small_message.bit_length() + 7) // 8, 'big')}")
    
    ciphertext = rsa.encrypt(small_message)
    print(f"Ciphertext: {ciphertext}")
    
    # Check vulnerability
    is_vulnerable = rsa.is_vulnerable_message(small_message)
    print(f"\nVulnerable to low exponent attack: {is_vulnerable}")
    if is_vulnerable:
        print(f"  m^{rsa.e} = {pow(small_message, rsa.e)}")
        print(f"  n = {public.n}")
        print(f"  m^{rsa.e} < n: {pow(small_message, rsa.e) < public.n}")
    
    # Decrypt normally
    decrypted = rsa.decrypt(ciphertext)
    print(f"\nDecrypted: {decrypted}")
    print(f"Success: {small_message == decrypted}")
    
    # Test with larger message (not vulnerable)
    print("\n" + "-" * 50)
    large_message = int.from_bytes(b"This is a much longer message" * 10, byteorder='big')
    
    # Ensure message is smaller than n
    if large_message >= public.n:
        large_message = large_message % (public.n - 1)
    
    print(f"\nLarger message bits: {large_message.bit_length()}")
    
    ciphertext2 = rsa.encrypt(large_message)
    print(f"Ciphertext: {str(ciphertext2)[:50]}...")
    
    is_vulnerable2 = rsa.is_vulnerable_message(large_message)
    print(f"Vulnerable to low exponent attack: {is_vulnerable2}")
    
    decrypted2 = rsa.decrypt(ciphertext2)
    print(f"Decryption success: {large_message == decrypted2}")
    
    return rsa


if __name__ == "__main__":
    print("Low Exponent RSA Demo")
    print("=" * 60)
    print("WARNING: e=3 without padding is vulnerable to attacks!")
    print("=" * 60)
    
    rsa = demonstrate_low_exponent()
    
    print("\n" + "=" * 60)
    print("Always use proper padding (OAEP) with low exponents!")

