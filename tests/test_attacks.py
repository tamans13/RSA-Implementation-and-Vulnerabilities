"""
Tests for RSA attacks
"""

import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent / 'src'))

from weak_variants.small_primes import SmallPrimesRSA
from weak_variants.low_exponent import LowExponentRSA, create_vulnerable_scenario
from weak_variants.common_modulus import CommonModulusRSA
from weak_variants.small_d import SmallDRSA
from attacks.factorization import trial_division, fermats_factorization
from attacks.low_exponent_attack import low_exponent_attack
from attacks.common_modulus_attack import common_modulus_attack
from attacks.wiener_attack import wiener_attack


def test_trial_division():
    """Test trial division factorization"""
    # Small primes
    n = 1009 * 1013
    result = trial_division(n)
    
    assert result is not None
    p, q = result
    assert p * q == n
    
    print("✓ test_trial_division passed")


def test_fermats_factorization():
    """Test Fermat's factorization"""
    # Close primes
    p = 1000000007
    q = 1000000009
    n = p * q
    
    result = fermats_factorization(n, max_iterations=1000)
    
    assert result is not None
    p_found, q_found = result
    assert p_found * q_found == n
    
    print("✓ test_fermats_factorization passed")


def test_low_exponent_attack():
    """Test low exponent attack"""
    rsa, message, ciphertext = create_vulnerable_scenario(bits=1024)
    
    # Verify vulnerability
    assert pow(message, 3) < rsa.public_key.n
    
    # Perform attack
    recovered = low_exponent_attack(ciphertext, rsa.e, rsa.public_key.n)
    
    assert recovered is not None
    assert recovered == message
    
    print("✓ test_low_exponent_attack passed")


def test_common_modulus_attack():
    """Test common modulus attack"""
    rsa = CommonModulusRSA(bits=512, num_users=2)
    keypairs = rsa.generate_keypairs()
    params = rsa.get_parameters()
    
    # Encrypt same message for both users
    message = 12345
    c1 = rsa.encrypt(message, 0)
    c2 = rsa.encrypt(message, 1)
    
    # Perform attack
    recovered = common_modulus_attack(
        c1, c2,
        params['exponents'][0],
        params['exponents'][1],
        params['n']
    )
    
    assert recovered == message
    
    print("✓ test_common_modulus_attack passed")


def test_wiener_attack():
    """Test Wiener's attack"""
    rsa = SmallDRSA(bits=512, d_bits_ratio=0.20)
    public, private = rsa.generate_keypair()
    
    # Verify vulnerability
    params = rsa.get_parameters()
    assert params['vulnerable_to_wiener']
    
    # Perform attack
    recovered_d = wiener_attack(public.e, public.n)
    
    assert recovered_d is not None
    assert recovered_d == private.d
    
    print("✓ test_wiener_attack passed")


def test_small_primes_encryption():
    """Test encryption/decryption with small primes"""
    rsa = SmallPrimesRSA(prime_bits=128)
    public, private = rsa.generate_keypair()
    
    message = 42
    ciphertext = rsa.encrypt(message)
    decrypted = rsa.decrypt(ciphertext)
    
    assert message == decrypted
    
    print("✓ test_small_primes_encryption passed")


def run_all_tests():
    """Run all attack tests"""
    print("\nRunning Attack Tests")
    print("=" * 50)
    print("Note: These tests may take a few seconds...\n")
    
    test_trial_division()
    test_fermats_factorization()
    test_low_exponent_attack()
    test_common_modulus_attack()
    test_wiener_attack()
    test_small_primes_encryption()
    
    print("\n" + "=" * 50)
    print("All attack tests passed! ✓")


if __name__ == "__main__":
    run_all_tests()

