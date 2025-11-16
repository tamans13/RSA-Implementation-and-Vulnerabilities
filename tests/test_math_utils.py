"""
Tests for core math utilities
"""

import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent / 'src'))

from core.math_utils import (
    gcd, extended_gcd, mod_inverse, is_prime,
    lcm, euler_phi, is_coprime, carmichael_lambda
)


def test_gcd():
    """Test GCD calculation"""
    assert gcd(48, 18) == 6
    assert gcd(100, 50) == 50
    assert gcd(17, 19) == 1
    assert gcd(0, 5) == 5
    print("✓ test_gcd passed")


def test_extended_gcd():
    """Test extended GCD"""
    g, x, y = extended_gcd(30, 20)
    assert g == 10
    assert 30*x + 20*y == g
    
    g, x, y = extended_gcd(35, 15)
    assert g == 5
    assert 35*x + 15*y == g
    print("✓ test_extended_gcd passed")


def test_mod_inverse():
    """Test modular inverse"""
    assert mod_inverse(3, 11) == 4
    assert (3 * 4) % 11 == 1
    
    assert mod_inverse(7, 26) == 15
    assert (7 * 15) % 26 == 1
    
    try:
        mod_inverse(2, 4)  # Should raise error
        assert False, "Should have raised ValueError"
    except ValueError:
        pass
    
    print("✓ test_mod_inverse passed")


def test_is_prime():
    """Test primality testing"""
    # Small primes
    assert is_prime(2)
    assert is_prime(3)
    assert is_prime(5)
    assert is_prime(17)
    assert is_prime(97)
    
    # Small composites
    assert not is_prime(1)
    assert not is_prime(4)
    assert not is_prime(15)
    assert not is_prime(100)
    
    # Larger primes
    assert is_prime(1009)
    assert is_prime(10007)
    
    print("✓ test_is_prime passed")


def test_lcm():
    """Test LCM calculation"""
    assert lcm(12, 18) == 36
    assert lcm(7, 5) == 35
    assert lcm(10, 15) == 30
    print("✓ test_lcm passed")


def test_euler_phi():
    """Test Euler's totient function"""
    # For n = p*q where p, q are prime
    assert euler_phi(3, 5) == 8  # (3-1)(5-1) = 8
    assert euler_phi(7, 11) == 60  # (7-1)(11-1) = 60
    print("✓ test_euler_phi passed")


def test_is_coprime():
    """Test coprime check"""
    assert is_coprime(3, 5)
    assert is_coprime(7, 11)
    assert not is_coprime(6, 9)
    assert not is_coprime(12, 18)
    print("✓ test_is_coprime passed")


def run_all_tests():
    """Run all math utils tests"""
    print("\nRunning Math Utils Tests")
    print("=" * 50)
    
    test_gcd()
    test_extended_gcd()
    test_mod_inverse()
    test_is_prime()
    test_lcm()
    test_euler_phi()
    test_is_coprime()
    
    print("\n" + "=" * 50)
    print("All math utils tests passed! ✓")


if __name__ == "__main__":
    run_all_tests()

