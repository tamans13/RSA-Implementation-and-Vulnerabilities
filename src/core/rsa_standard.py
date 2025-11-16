"""
Standard RSA Implementation

Implements secure RSA encryption and decryption with proper practices:
- Uses large key sizes (1024-bit minimum, 2048-bit recommended)
- Standard public exponent (e = 65537)
- Proper padding (OAEP recommended, PKCS#1 v1.5 supported)
"""

import sys
from pathlib import Path
from typing import Tuple, Union
import hashlib
import os

# Add parent directory to path for imports
sys.path.append(str(Path(__file__).parent.parent))

from core.key_generation import RSAKey, generate_keypair
from core.math_utils import mod_inverse


class RSAStandard:
    """
    Standard RSA encryption/decryption implementation.
    
    This class provides secure RSA operations with proper key sizes
    and basic padding schemes.
    """
    
    def __init__(self, bits: int = 2048, e: int = 65537):
        """
        Initialize RSA instance.
        
        Args:
            bits: Bit length for each prime (default 2048)
            e: Public exponent (default 65537)
        """
        self.bits = bits
        self.e = e
        self.public_key = None
        self.private_key = None
    
    def generate_keypair(self) -> Tuple[RSAKey, RSAKey]:
        """
        Generate new RSA keypair.
        
        Returns:
            Tuple of (public_key, private_key)
        """
        self.public_key, self.private_key = generate_keypair(self.bits, self.e)
        return self.public_key, self.private_key
    
    def encrypt(self, message: Union[bytes, int], public_key: RSAKey) -> int:
        """
        Encrypt message using public key.
        
        Args:
            message: Message as bytes or integer
            public_key: RSA public key
            
        Returns:
            Ciphertext as integer
            
        Note:
            If message is bytes, it's converted to integer.
            For production use, proper padding (OAEP) should be applied.
        """
        # Convert bytes to integer if needed
        if isinstance(message, bytes):
            m = int.from_bytes(message, byteorder='big')
        else:
            m = message
        
        # Verify message is in valid range
        if m >= public_key.n:
            raise ValueError(f"Message too large: m >= n. Message must be smaller than modulus.")
        
        # c = m^e mod n
        ciphertext = pow(m, public_key.e, public_key.n)
        return ciphertext
    
    def decrypt(self, ciphertext: int, private_key: RSAKey) -> int:
        """
        Decrypt ciphertext using private key.
        
        Args:
            ciphertext: Ciphertext as integer
            private_key: RSA private key
            
        Returns:
            Plaintext as integer
        """
        if not private_key.is_private():
            raise ValueError("Private key required for decryption")
        
        # m = c^d mod n
        plaintext = pow(ciphertext, private_key.d, private_key.n)
        return plaintext
    
    def encrypt_bytes(self, message: bytes, public_key: RSAKey, 
                     padding: str = 'pkcs1') -> bytes:
        """
        Encrypt bytes with padding.
        
        Args:
            message: Message as bytes
            public_key: RSA public key
            padding: Padding scheme ('pkcs1', 'none')
            
        Returns:
            Ciphertext as bytes
        """
        if padding == 'pkcs1':
            padded = self._pkcs1_pad(message, public_key.n.bit_length() // 8)
        elif padding == 'none':
            padded = message
        else:
            raise ValueError(f"Unknown padding scheme: {padding}")
        
        ciphertext_int = self.encrypt(padded, public_key)
        
        # Convert to bytes with fixed length
        byte_length = (public_key.n.bit_length() + 7) // 8
        return ciphertext_int.to_bytes(byte_length, byteorder='big')
    
    def decrypt_bytes(self, ciphertext: bytes, private_key: RSAKey,
                     padding: str = 'pkcs1') -> bytes:
        """
        Decrypt bytes with padding removal.
        
        Args:
            ciphertext: Ciphertext as bytes
            private_key: RSA private key
            padding: Padding scheme ('pkcs1', 'none')
            
        Returns:
            Original message as bytes
        """
        ciphertext_int = int.from_bytes(ciphertext, byteorder='big')
        plaintext_int = self.decrypt(ciphertext_int, private_key)
        
        # Convert to bytes
        byte_length = (private_key.n.bit_length() + 7) // 8
        plaintext_bytes = plaintext_int.to_bytes(byte_length, byteorder='big')
        
        if padding == 'pkcs1':
            return self._pkcs1_unpad(plaintext_bytes)
        elif padding == 'none':
            return plaintext_bytes
        else:
            raise ValueError(f"Unknown padding scheme: {padding}")
    
    def _pkcs1_pad(self, message: bytes, target_length: int) -> bytes:
        """
        Apply PKCS#1 v1.5 padding.
        
        Format: 0x00 || 0x02 || random_padding || 0x00 || message
        
        Args:
            message: Original message
            target_length: Target length in bytes
            
        Returns:
            Padded message
        """
        message_length = len(message)
        
        if message_length > target_length - 11:
            raise ValueError("Message too long for padding")
        
        padding_length = target_length - message_length - 3
        
        # Generate random padding (non-zero bytes)
        random_padding = bytearray()
        while len(random_padding) < padding_length:
            byte = os.urandom(1)[0]
            if byte != 0:
                random_padding.append(byte)
        
        # Construct padded message
        padded = bytes([0x00, 0x02]) + bytes(random_padding) + bytes([0x00]) + message
        return padded
    
    def _pkcs1_unpad(self, padded: bytes) -> bytes:
        """
        Remove PKCS#1 v1.5 padding.
        
        Args:
            padded: Padded message
            
        Returns:
            Original message
        """
        if len(padded) < 11:
            raise ValueError("Invalid padded message")
        
        if padded[0] != 0x00 or padded[1] != 0x02:
            raise ValueError("Invalid padding format")
        
        # Find separator (0x00 after random padding)
        separator_index = padded.find(b'\x00', 2)
        
        if separator_index == -1:
            raise ValueError("Invalid padding: no separator found")
        
        return padded[separator_index + 1:]
    
    def sign(self, message: bytes, private_key: RSAKey) -> int:
        """
        Sign message using private key (basic signature).
        
        Args:
            message: Message to sign
            private_key: RSA private key
            
        Returns:
            Signature as integer
            
        Note:
            This uses a simple hash-and-sign approach.
            Production systems should use PSS or similar.
        """
        # Hash the message
        hash_obj = hashlib.sha256(message)
        message_hash = int.from_bytes(hash_obj.digest(), byteorder='big')
        
        # Sign: s = hash^d mod n
        signature = pow(message_hash, private_key.d, private_key.n)
        return signature
    
    def verify(self, message: bytes, signature: int, public_key: RSAKey) -> bool:
        """
        Verify signature using public key.
        
        Args:
            message: Original message
            signature: Signature to verify
            public_key: RSA public key
            
        Returns:
            True if signature is valid, False otherwise
        """
        # Hash the message
        hash_obj = hashlib.sha256(message)
        message_hash = int.from_bytes(hash_obj.digest(), byteorder='big')
        
        # Verify: hash' = s^e mod n
        recovered_hash = pow(signature, public_key.e, public_key.n)
        
        return message_hash == recovered_hash


def textbook_rsa_encrypt(message: int, e: int, n: int) -> int:
    """
    Textbook RSA encryption (no padding).
    
    c = m^e mod n
    
    Args:
        message: Plaintext as integer
        e: Public exponent
        n: Modulus
        
    Returns:
        Ciphertext as integer
        
    Warning:
        Textbook RSA without padding is insecure!
    """
    if message >= n:
        raise ValueError("Message must be less than modulus")
    return pow(message, e, n)


def textbook_rsa_decrypt(ciphertext: int, d: int, n: int) -> int:
    """
    Textbook RSA decryption (no padding).
    
    m = c^d mod n
    
    Args:
        ciphertext: Ciphertext as integer
        d: Private exponent
        n: Modulus
        
    Returns:
        Plaintext as integer
    """
    return pow(ciphertext, d, n)


if __name__ == "__main__":
    print("RSA Standard Implementation Demo")
    print("=" * 50)
    
    # Initialize RSA
    print("\n1. Generating 1024-bit RSA keypair...")
    rsa = RSAStandard(bits=1024)
    public_key, private_key = rsa.generate_keypair()
    print(f"   Public key (e, n): ({public_key.e}, n={public_key.n.bit_length()} bits)")
    print(f"   Private key (d, n): (d={private_key.d.bit_length()} bits, n={private_key.n.bit_length()} bits)")
    
    # Test integer encryption
    print("\n2. Encrypting integer message...")
    message_int = 42
    print(f"   Original message: {message_int}")
    
    ciphertext_int = rsa.encrypt(message_int, public_key)
    print(f"   Ciphertext: {ciphertext_int}")
    
    decrypted_int = rsa.decrypt(ciphertext_int, private_key)
    print(f"   Decrypted: {decrypted_int}")
    print(f"   Success: {message_int == decrypted_int}")
    
    # Test bytes encryption with padding
    print("\n3. Encrypting bytes with PKCS#1 padding...")
    message_bytes = b"Hello, RSA!"
    print(f"   Original message: {message_bytes.decode()}")
    
    ciphertext_bytes = rsa.encrypt_bytes(message_bytes, public_key, padding='pkcs1')
    print(f"   Ciphertext length: {len(ciphertext_bytes)} bytes")
    
    decrypted_bytes = rsa.decrypt_bytes(ciphertext_bytes, private_key, padding='pkcs1')
    print(f"   Decrypted: {decrypted_bytes.decode()}")
    print(f"   Success: {message_bytes == decrypted_bytes}")
    
    # Test signature
    print("\n4. Signing and verifying message...")
    message_to_sign = b"Important message"
    signature = rsa.sign(message_to_sign, private_key)
    print(f"   Message: {message_to_sign.decode()}")
    print(f"   Signature: {signature}")
    
    is_valid = rsa.verify(message_to_sign, signature, public_key)
    print(f"   Signature valid: {is_valid}")
    
    # Test with tampered message
    tampered_message = b"Tampered message"
    is_valid_tampered = rsa.verify(tampered_message, signature, public_key)
    print(f"   Tampered signature valid: {is_valid_tampered}")
    
    print("\n" + "=" * 50)
    print("Demo complete!")

