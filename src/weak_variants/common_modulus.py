"""
RSA with Common Modulus

Demonstrates the security vulnerability when multiple users share the same modulus N
but use different public exponents e.

If the same message m is encrypted for two users with coprime exponents e1 and e2,
an attacker can recover m without knowing the private keys.

WARNING: Never share moduli between users! For educational purposes only.
"""

import sys
from pathlib import Path
from typing import List, Tuple

sys.path.append(str(Path(__file__).parent.parent))

from core.key_generation import RSAKey, generate_common_modulus_keys
from core.rsa_standard import textbook_rsa_encrypt, textbook_rsa_decrypt
from core.math_utils import gcd, extended_gcd


class CommonModulusRSA:
    """
    RSA implementation with shared modulus (intentionally vulnerable).
    
    Multiple keypairs share the same N but have different public exponents.
    """
    
    def __init__(self, bits: int = 1024, num_users: int = 2):
        """
        Initialize RSA with common modulus.
        
        Args:
            bits: Bit length for each prime
            num_users: Number of users sharing the modulus
        """
        self.bits = bits
        self.num_users = num_users
        self.keypairs = []
        self.n = None
    
    def generate_keypairs(self) -> List[Tuple[RSAKey, RSAKey]]:
        """
        Generate multiple RSA keypairs with shared modulus.
        
        Returns:
            List of (public_key, private_key) tuples
        """
        self.keypairs = generate_common_modulus_keys(self.bits, self.num_users)
        self.n = self.keypairs[0][0].n
        
        # Verify all share same modulus
        for pub, _ in self.keypairs:
            assert pub.n == self.n, "Keypairs don't share modulus"
        
        return self.keypairs
    
    def encrypt(self, message: int, user_index: int) -> int:
        """
        Encrypt message for a specific user.
        
        Args:
            message: Plaintext as integer
            user_index: Index of user (0 to num_users-1)
            
        Returns:
            Ciphertext as integer
        """
        if not self.keypairs:
            raise ValueError("Must generate keypairs first")
        
        public_key = self.keypairs[user_index][0]
        return textbook_rsa_encrypt(message, public_key.e, public_key.n)
    
    def decrypt(self, ciphertext: int, user_index: int) -> int:
        """
        Decrypt ciphertext for a specific user.
        
        Args:
            ciphertext: Ciphertext as integer
            user_index: Index of user
            
        Returns:
            Plaintext as integer
        """
        if not self.keypairs:
            raise ValueError("Must generate keypairs first")
        
        private_key = self.keypairs[user_index][1]
        return textbook_rsa_decrypt(ciphertext, private_key.d, private_key.n)
    
    def get_public_keys(self) -> List[RSAKey]:
        """
        Get all public keys.
        
        Returns:
            List of public keys
        """
        return [pub for pub, _ in self.keypairs]
    
    def get_parameters(self) -> dict:
        """
        Get common modulus parameters.
        
        Returns:
            Dictionary with shared n and list of exponents
        """
        return {
            'n': self.n,
            'n_bits': self.n.bit_length() if self.n else None,
            'exponents': [pub.e for pub, _ in self.keypairs],
            'num_users': self.num_users
        }


def verify_coprime_exponents(e1: int, e2: int) -> bool:
    """
    Verify that two exponents are coprime.
    
    The common modulus attack requires gcd(e1, e2) = 1.
    
    Args:
        e1: First exponent
        e2: Second exponent
        
    Returns:
        True if coprime, False otherwise
    """
    return gcd(e1, e2) == 1


def demonstrate_common_modulus():
    """
    Demonstrate RSA with common modulus.
    """
    print("\nRSA with Common Modulus")
    print("=" * 50)
    
    # Generate keypairs with shared modulus
    rsa = CommonModulusRSA(bits=1024, num_users=2)
    keypairs = rsa.generate_keypairs()
    
    params = rsa.get_parameters()
    print(f"Shared modulus bits: {params['n_bits']}")
    print(f"Number of users: {params['num_users']}")
    print(f"\nUser exponents:")
    for i, e in enumerate(params['exponents']):
        print(f"  User {i+1}: e = {e}")
    
    # Verify exponents are coprime
    e1, e2 = params['exponents'][0], params['exponents'][1]
    print(f"\ngcd(e1, e2) = {gcd(e1, e2)}")
    print(f"Exponents coprime: {verify_coprime_exponents(e1, e2)}")
    
    # Encrypt same message for both users
    message = 12345
    print(f"\nOriginal message: {message}")
    
    c1 = rsa.encrypt(message, user_index=0)
    c2 = rsa.encrypt(message, user_index=1)
    
    print(f"\nCiphertext for User 1: {c1}")
    print(f"Ciphertext for User 2: {c2}")
    
    # Normal decryption
    decrypted1 = rsa.decrypt(c1, user_index=0)
    decrypted2 = rsa.decrypt(c2, user_index=1)
    
    print(f"\nUser 1 decrypts: {decrypted1}")
    print(f"User 2 decrypts: {decrypted2}")
    print(f"Both successful: {decrypted1 == message and decrypted2 == message}")
    
    print("\n" + "=" * 50)
    print("VULNERABILITY: An attacker with both ciphertexts can")
    print("recover the message without private keys!")
    
    return rsa, message, c1, c2


if __name__ == "__main__":
    print("Common Modulus RSA Demo")
    print("=" * 60)
    print("WARNING: Sharing modulus is a critical security flaw!")
    print("=" * 60)
    
    rsa, message, c1, c2 = demonstrate_common_modulus()
    
    print("\n" + "=" * 60)
    print("Each user MUST have their own unique modulus!")

