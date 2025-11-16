# RSA Cryptography: Secure Implementation and Attack Demonstrations

## Overview

This project implements RSA encryption with both secure and intentionally weak parameters, demonstrating practical attacks against vulnerable implementations. Created for university cryptography coursework.

## Project Structure

```
rsa-crypto-project/
├── README.md
├── requirements.txt
├── src/
│   ├── core/              # Secure RSA implementation
│   │   ├── rsa_standard.py
│   │   ├── key_generation.py
│   │   └── math_utils.py
│   ├── weak_variants/     # Intentionally vulnerable implementations
│   │   ├── small_primes.py
│   │   ├── low_exponent.py
│   │   ├── common_modulus.py
│   │   ├── small_d.py
│   │   └── bad_rng.py
│   ├── attacks/           # Attack implementations
│   │   ├── factorization.py
│   │   ├── low_exponent_attack.py
│   │   ├── common_modulus_attack.py
│   │   ├── wiener_attack.py
│   │   └── bad_rng_attack.py
│   └── utils/             # Helper utilities
│       ├── prime_generator.py
│       ├── benchmarking.py
│       └── visualization.py
├── demos/                 # Demonstration scripts
│   ├── demo_standard_rsa.py
│   ├── demo_small_primes.py
│   ├── demo_low_exponent.py
│   ├── demo_common_modulus.py
│   ├── demo_wiener.py
│   ├── demo_broadcast.py
│   └── demo_bad_rng.py
└── tests/                 # Unit tests
```

## Installation

1. Clone this repository
2. Install dependencies:

```bash
pip install -r requirements.txt
```

Note: `gmpy2` may require GMP library. On macOS:
```bash
brew install gmp
pip install gmpy2
```

On Ubuntu/Debian:
```bash
sudo apt-get install libgmp-dev libmpfr-dev libmpc-dev
pip install gmpy2
```

## Usage

### Standard RSA Encryption

```python
from src.core.rsa_standard import RSAStandard

# Generate 2048-bit keypair
rsa = RSAStandard(bits=2048)
public_key, private_key = rsa.generate_keypair()

# Encrypt message
message = b"Hello, RSA!"
ciphertext = rsa.encrypt(message, public_key)

# Decrypt
plaintext = rsa.decrypt(ciphertext, private_key)
```

### Running Demos

```bash
# Individual demos
python demos/demo_standard_rsa.py
python demos/demo_small_primes.py
python demos/demo_low_exponent.py      # Small public exponent (e) attack
python demos/demo_common_modulus.py
python demos/demo_wiener.py            # Small private exponent (d) attack
python demos/demo_broadcast.py         # Broadcast attack (same e, different n)
python demos/demo_bad_rng.py           # Bad RNG (duplicate/low entropy primes)
```

### Running Tests

```bash
pytest tests/
```

## Implemented Attacks

### 1. Factorization Attacks (Small Primes)
- **Trial Division**: Efficient for small factors
- **Fermat's Method**: Exploits primes that are close together
- **Pollard's Rho**: Probabilistic factorization for moderate-sized composites
- **Target**: RSA with small or close primes

### 2. Small Public Exponent (e) Attack
- **Cube Root Attack**: When m³ < N, ciphertext can be directly cube-rooted
- **Target**: RSA with e=3 and unpadded small messages
- **Also known as**: Low Exponent Attack

### 3. Common Modulus Attack
- **Bezout's Identity**: Exploits shared modulus with coprime exponents
- **Target**: Multiple users sharing the same N

### 4. Small Private Exponent (d) Attack
- **Wiener's Attack**: Uses continued fractions to recover d when d < N^0.25
- **Target**: RSA with small private exponent
- **Method**: Continued fractions

### 5. Broadcast Attack (Hastad's Attack)
- **Chinese Remainder Theorem**: Recovers message sent to k ≥ e recipients
- **Target**: Same message encrypted with same e but different n values
- **Condition**: Need at least e ciphertexts to recover message
- **Method**: CRT + e-th root extraction

### 6. Bad Random Number Generator (RNG) Attacks
- **Perfect Square Detection**: When p = q (duplicate primes), n = p² is trivially factored
- **Low Entropy Exhaustive Search**: When primes have only a few random bits
- **Target**: RSA with flawed random number generation
- **Real-world examples**: Debian OpenSSL bug (2006-2008), predictable RNG states
- **Impact**: Complete key recovery in seconds

## Educational Purpose

⚠️ **WARNING**: This project contains intentionally vulnerable cryptographic implementations for educational purposes only. **NEVER** use these weak variants in production systems.

### Key Lessons

1. **Key Size Matters**: Small primes make factorization trivial
2. **Parameter Selection**: e=3 without proper padding is dangerous
3. **Shared Secrets**: Never reuse moduli across keypairs
4. **Private Key Protection**: Small d values compromise security

## Security Best Practices

✅ **DO**:
- Use 2048-bit or larger keys
- Use e = 65537 (standard public exponent)
- Apply proper padding (OAEP for RSA)
- Generate unique keypairs for each entity
- Use established libraries (OpenSSL, cryptography.io)

❌ **DON'T**:
- Use small primes (<512 bits)
- Use e=3 without padding
- Share moduli between users
- Use small private exponents
- Implement crypto without expert review

## Performance Benchmarks

All attacks include timing benchmarks showing:
- Attack execution time
- Success/failure indicators
- Key size impact on attack feasibility

## References

- [RSA (cryptosystem) - Wikipedia](https://en.wikipedia.org/wiki/RSA_(cryptosystem))
- Boneh, D. "Twenty Years of Attacks on the RSA Cryptosystem"
- Wiener, M. "Cryptanalysis of Short RSA Secret Exponents"

## License

Educational use only. See instructor for academic integrity guidelines.

## Author

Created for SC4030 Cryptography Course

