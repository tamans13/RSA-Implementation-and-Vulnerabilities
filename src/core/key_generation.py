"""
RSA Key Generation

Provides utilities for generating RSA public and private keys.
Supports various parameter selections including standard and weak configurations.
"""

import sys
from pathlib import Path
from typing import Tuple, Optional

# Add parent directory to path for imports
sys.path.append(str(Path(__file__).parent.parent))

from core.math_utils import gcd, mod_inverse, euler_phi, is_coprime
from utils.prime_generator import generate_prime


class RSAKey:
    """Container for RSA key components"""
    
    def __init__(self, n: int, e: int, d: Optional[int] = None, 
                 p: Optional[int] = None, q: Optional[int] = None):
        """
        Initialize RSA key.
        
        Args:
            n: Modulus (n = p * q)
            e: Public exponent
            d: Private exponent (optional, for private key)
            p: First prime factor (optional, for private key)
            q: Second prime factor (optional, for private key)
        """
        self.n = n
        self.e = e
        self.d = d
        self.p = p
        self.q = q
    
    def is_private(self) -> bool:
        """Check if this key contains private components"""
        return self.d is not None
    
    def get_public_key(self) -> Tuple[int, int]:
        """Return public key as (e, n)"""
        return (self.e, self.n)
    
    def get_private_key(self) -> Tuple[int, int]:
        """Return private key as (d, n)"""
        if not self.is_private():
            raise ValueError("This key does not contain private components")
        return (self.d, self.n)
    
    def __repr__(self):
        key_type = "Private" if self.is_private() else "Public"
        return f"RSAKey({key_type}, n={self.n.bit_length()} bits)"


def generate_keypair(bits: int = 2048, e: int = 65537, 
                     p: Optional[int] = None, q: Optional[int] = None) -> Tuple[RSAKey, RSAKey]:
    """
    Generate RSA public and private keypair.
    
    Args:
        bits: Bit length for each prime (total modulus ~2*bits)
        e: Public exponent (default 65537, standard choice)
        p: Optional pre-generated first prime
        q: Optional pre-generated second prime
        
    Returns:
        Tuple of (public_key, private_key) as RSAKey objects
        
    Raises:
        ValueError: If e is not coprime to φ(n)
        
    Example:
        >>> public, private = generate_keypair(2048)
        >>> public.n.bit_length()
        ~4096
    """
    # Generate primes if not provided
    if p is None:
        p = generate_prime(bits)
    if q is None:
        q = generate_prime(bits)
        # Ensure p != q
        while q == p:
            q = generate_prime(bits)
    
    # Compute n and φ(n)
    n = p * q
    phi_n = euler_phi(p, q)
    
    # Verify e is coprime to φ(n)
    if not is_coprime(e, phi_n):
        raise ValueError(f"e={e} is not coprime to φ(n)={phi_n}")
    
    # Compute private exponent d = e^(-1) mod φ(n)
    d = mod_inverse(e, phi_n)
    
    # Create key objects
    public_key = RSAKey(n=n, e=e)
    private_key = RSAKey(n=n, e=e, d=d, p=p, q=q)
    
    return public_key, private_key


def generate_keypair_with_primes(p: int, q: int, e: int = 65537) -> Tuple[RSAKey, RSAKey]:
    """
    Generate RSA keypair from specific primes.
    
    Useful for testing and weak key generation.
    
    Args:
        p: First prime
        q: Second prime
        e: Public exponent
        
    Returns:
        Tuple of (public_key, private_key)
    """
    return generate_keypair(bits=0, e=e, p=p, q=q)


def generate_keypair_low_e(bits: int = 2048, e: int = 3) -> Tuple[RSAKey, RSAKey]:
    """
    Generate RSA keypair with low public exponent (e=3).
    
    This is vulnerable to low exponent attacks when messages are small
    and no padding is used.
    
    Args:
        bits: Bit length for each prime
        e: Public exponent (default 3)
        
    Returns:
        Tuple of (public_key, private_key)
        
    Note:
        The function will regenerate primes until e is coprime to φ(n).
        For e=3, this requires that neither (p-1) nor (q-1) is divisible by 3.
    """
    max_attempts = 100
    
    for _ in range(max_attempts):
        p = generate_prime(bits)
        q = generate_prime(bits)
        
        # Ensure p != q
        while q == p:
            q = generate_prime(bits)
        
        phi_n = euler_phi(p, q)
        
        # Check if e is coprime to φ(n)
        if is_coprime(e, phi_n):
            return generate_keypair(bits=0, e=e, p=p, q=q)
    
    raise ValueError(f"Could not generate keypair with e={e} after {max_attempts} attempts")


def generate_weak_d_keypair(bits: int = 2048, d_bits_ratio: float = 0.25) -> Tuple[RSAKey, RSAKey]:
    """
    Generate RSA keypair with small private exponent d.
    
    This is vulnerable to Wiener's attack when d < N^0.25.
    
    Args:
        bits: Bit length for each prime
        d_bits_ratio: Ratio of d's bit length to n's (default 0.25)
        
    Returns:
        Tuple of (public_key, private_key) with small d
        
    Note:
        This creates intentionally weak keys for demonstration.
    """
    p = generate_prime(bits)
    q = generate_prime(bits)
    
    while q == p:
        q = generate_prime(bits)
    
    n = p * q
    phi_n = euler_phi(p, q)
    
    # Generate small d
    d_bits = int(n.bit_length() * d_bits_ratio)
    
    # Try to find a suitable small d
    import random
    max_attempts = 1000
    
    for _ in range(max_attempts):
        d = random.getrandbits(d_bits) | 1  # Ensure odd
        
        if d >= 2 and is_coprime(d, phi_n):
            try:
                # Compute e = d^(-1) mod φ(n)
                e = mod_inverse(d, phi_n)
                
                # Verify the keypair
                if (e * d) % phi_n == 1:
                    public_key = RSAKey(n=n, e=e)
                    private_key = RSAKey(n=n, e=e, d=d, p=p, q=q)
                    return public_key, private_key
            except ValueError:
                continue
    
    raise ValueError(f"Could not generate keypair with small d after {max_attempts} attempts")


def generate_common_modulus_keys(bits: int = 2048, num_keys: int = 2) -> list:
    """
    Generate multiple RSA keypairs sharing the same modulus.
    
    This is a security vulnerability - if the same message is encrypted
    with different exponents using the same modulus, it can be recovered.
    
    Args:
        bits: Bit length for each prime
        num_keys: Number of keypairs to generate (default 2)
        
    Returns:
        List of (public_key, private_key) tuples, all sharing same n
        
    Warning:
        Intentionally insecure for educational purposes!
    """
    # Generate primes once
    p = generate_prime(bits)
    q = generate_prime(bits)
    
    while q == p:
        q = generate_prime(bits)
    
    n = p * q
    phi_n = euler_phi(p, q)
    
    # Standard public exponents that are likely coprime
    common_exponents = [3, 5, 7, 11, 13, 17, 65537]
    
    keypairs = []
    used_exponents = set()
    
    for i in range(num_keys):
        # Find unused exponent that's coprime to φ(n)
        for e in common_exponents:
            if e not in used_exponents and is_coprime(e, phi_n):
                d = mod_inverse(e, phi_n)
                
                public_key = RSAKey(n=n, e=e)
                private_key = RSAKey(n=n, e=e, d=d, p=p, q=q)
                
                keypairs.append((public_key, private_key))
                used_exponents.add(e)
                break
        else:
            raise ValueError(f"Could not find suitable exponent for key {i+1}")
    
    return keypairs


def key_info(key: RSAKey) -> dict:
    """
    Get detailed information about an RSA key.
    
    Args:
        key: RSAKey object
        
    Returns:
        Dictionary with key properties
    """
    info = {
        'type': 'private' if key.is_private() else 'public',
        'n_bits': key.n.bit_length(),
        'e': key.e,
        'e_bits': key.e.bit_length(),
        'n': key.n
    }
    
    if key.is_private():
        info.update({
            'd': key.d,
            'd_bits': key.d.bit_length(),
            'p': key.p,
            'q': key.q,
            'p_bits': key.p.bit_length() if key.p else None,
            'q_bits': key.q.bit_length() if key.q else None,
        })
        
        # Calculate d/n ratio for Wiener's attack vulnerability
        if key.d:
            d_to_n_ratio = key.d.bit_length() / key.n.bit_length()
            info['d_to_n_ratio'] = d_to_n_ratio
            info['wiener_vulnerable'] = d_to_n_ratio < 0.25
    
    return info


if __name__ == "__main__":
    print("RSA Key Generation Demo")
    print("=" * 50)
    
    # Standard keypair
    print("\n1. Standard RSA-2048 keypair:")
    pub, priv = generate_keypair(1024)
    info = key_info(priv)
    print(f"   Modulus bits: {info['n_bits']}")
    print(f"   Public exponent (e): {info['e']}")
    print(f"   Private exponent (d) bits: {info['d_bits']}")
    
    # Low exponent
    print("\n2. Low exponent keypair (e=3):")
    pub, priv = generate_keypair_low_e(512, e=3)
    info = key_info(pub)
    print(f"   Modulus bits: {info['n_bits']}")
    print(f"   Public exponent (e): {info['e']}")
    
    # Small d
    print("\n3. Small d keypair (Wiener vulnerable):")
    pub, priv = generate_weak_d_keypair(512, d_bits_ratio=0.20)
    info = key_info(priv)
    print(f"   Modulus bits: {info['n_bits']}")
    print(f"   Private exponent (d) bits: {info['d_bits']}")
    print(f"   d/n ratio: {info['d_to_n_ratio']:.4f}")
    print(f"   Wiener vulnerable: {info['wiener_vulnerable']}")
    
    # Common modulus
    print("\n4. Common modulus keypairs:")
    keypairs = generate_common_modulus_keys(512, num_keys=2)
    for i, (pub, priv) in enumerate(keypairs, 1):
        print(f"   Key {i}: n={pub.n.bit_length()} bits, e={pub.e}")
    print(f"   Same modulus: {keypairs[0][0].n == keypairs[1][0].n}")
    
    print("\n" + "=" * 50)

