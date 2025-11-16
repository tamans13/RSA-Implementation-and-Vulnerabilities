"""
Tests for standard RSA implementation
"""

import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent / 'src'))

from core.rsa_standard import RSAStandard, textbook_rsa_encrypt, textbook_rsa_decrypt


def test_key_generation():
    """Test RSA key generation"""
    rsa = RSAStandard(bits=512, e=65537)
    public, private = rsa.generate_keypair()
    
    assert public.n == private.n
    assert public.e == 65537
    assert private.d is not None
    assert private.p is not None
    assert private.q is not None
    assert private.p * private.q == public.n
    
    print("✓ test_key_generation passed")


def test_integer_encryption():
    """Test integer encryption/decryption"""
    rsa = RSAStandard(bits=512)
    public, private = rsa.generate_keypair()
    
    message = 12345
    ciphertext = rsa.encrypt(message, public)
    decrypted = rsa.decrypt(ciphertext, private)
    
    assert message == decrypted
    assert message != ciphertext
    
    print("✓ test_integer_encryption passed")


def test_bytes_encryption():
    """Test bytes encryption/decryption with padding"""
    rsa = RSAStandard(bits=512)
    public, private = rsa.generate_keypair()
    
    message = b"Hello, RSA!"
    ciphertext = rsa.encrypt_bytes(message, public, padding='pkcs1')
    decrypted = rsa.decrypt_bytes(ciphertext, private, padding='pkcs1')
    
    assert message == decrypted
    
    print("✓ test_bytes_encryption passed")


def test_signature():
    """Test digital signature"""
    rsa = RSAStandard(bits=512)
    public, private = rsa.generate_keypair()
    
    message = b"Important message"
    signature = rsa.sign(message, private)
    
    # Valid signature
    assert rsa.verify(message, signature, public)
    
    # Invalid signature (tampered message)
    tampered = b"Tampered message"
    assert not rsa.verify(tampered, signature, public)
    
    print("✓ test_signature passed")


def test_textbook_rsa():
    """Test textbook RSA functions"""
    from core.key_generation import generate_keypair
    
    public, private = generate_keypair(bits=512)
    
    message = 42
    ciphertext = textbook_rsa_encrypt(message, public.e, public.n)
    decrypted = textbook_rsa_decrypt(ciphertext, private.d, private.n)
    
    assert message == decrypted
    
    print("✓ test_textbook_rsa passed")


def run_all_tests():
    """Run all RSA standard tests"""
    print("\nRunning RSA Standard Tests")
    print("=" * 50)
    
    test_key_generation()
    test_integer_encryption()
    test_bytes_encryption()
    test_signature()
    test_textbook_rsa()
    
    print("\n" + "=" * 50)
    print("All RSA standard tests passed! ✓")


if __name__ == "__main__":
    run_all_tests()

