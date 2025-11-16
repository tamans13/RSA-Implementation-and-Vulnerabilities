# RSA Cryptography Project - Quick Start Guide

## Installation

1. **Navigate to project directory:**
```bash
cd rsa-crypto-project
```

2. **Install dependencies:**
```bash
pip install -r requirements.txt
```

> **Note:** If `gmpy2` installation fails, you may need to install GMP library first:
> - macOS: `brew install gmp`
> - Ubuntu/Debian: `sudo apt-get install libgmp-dev libmpfr-dev libmpc-dev`

## Running the Project

### Option 1: Use the Launcher (Recommended)

Run the interactive launcher to select demos:

```bash
python run.py
```

This will show a menu with all available demos and tests.

---

### Option 2: Individual Demos

Run specific demonstrations:

```bash
# Standard secure RSA
python demos/demo_standard_rsa.py

# Small primes factorization attack
python demos/demo_small_primes.py

# Small public exponent (e=3) attack
python demos/demo_low_exponent.py

# Common modulus attack
python demos/demo_common_modulus.py

# Small private exponent (d) attack - Wiener's method
python demos/demo_wiener.py

# Broadcast attack - same e, different n
python demos/demo_broadcast.py

# Bad RNG attacks - duplicate or low entropy primes
python demos/demo_bad_rng.py
```

---

### Option 3: Running Tests

Verify all implementations:

```bash
# Run all tests
python tests/test_all.py

# Or individual test modules
python tests/test_math_utils.py
python tests/test_rsa_standard.py
python tests/test_attacks.py
```

---

## Project Structure Overview

```
rsa-crypto-project/
├── src/
│   ├── core/              # Secure RSA implementation
│   ├── weak_variants/     # Vulnerable implementations
│   ├── attacks/           # Attack implementations
│   └── utils/             # Helper utilities
├── demos/                 # Demonstration scripts
└── tests/                 # Test suite
```

---

## Quick Examples

### Example 1: Secure RSA

```python
from src.core.rsa_standard import RSAStandard

# Generate keypair
rsa = RSAStandard(bits=2048)
public, private = rsa.generate_keypair()

# Encrypt
message = b"Secret message"
ciphertext = rsa.encrypt_bytes(message, public)

# Decrypt
plaintext = rsa.decrypt_bytes(ciphertext, private)
```

### Example 2: Attack Small Primes

```python
from src.weak_variants.small_primes import SmallPrimesRSA
from src.attacks.factorization import trial_division

# Create weak RSA
rsa = SmallPrimesRSA(prime_bits=64)
public, private = rsa.generate_keypair()

# Attack
n = public.n
factors = trial_division(n)
print(f"Factored! p={factors[0]}, q={factors[1]}")
```

### Example 3: Low Exponent Attack

```python
from src.weak_variants.low_exponent import create_vulnerable_scenario
from src.attacks.low_exponent_attack import low_exponent_attack

# Create vulnerable scenario
rsa, message, ciphertext = create_vulnerable_scenario()

# Attack
recovered = low_exponent_attack(ciphertext, rsa.e, rsa.public_key.n)
print(f"Recovered: {recovered}")
```

---

## Common Issues

### Issue: ModuleNotFoundError

**Solution:** Make sure you're running from the correct directory and using absolute imports:

```bash
cd rsa-crypto-project
python demos/demo_standard_rsa.py
```

### Issue: gmpy2 won't install

**Solution:** Install GMP library first (see Installation section above)

### Issue: Tests take too long

**Note:** Some tests (especially factorization) are intentionally slow to demonstrate attack difficulty. This is expected behavior.

---

## Next Steps

1. ✅ Use the launcher (`python run.py`) to explore all demos
2. ✅ Run individual demos to see specific attacks
3. ✅ Run tests to verify everything works
4. ✅ Read the code to understand implementations
5. ✅ Experiment with different parameters

---

## Educational Use

⚠️ **WARNING:** This project contains intentionally vulnerable implementations for educational purposes only. **NEVER** use these weak variants in production!

**Learning Objectives:**
- Understand RSA fundamentals
- Learn why parameter selection matters
- See practical attacks in action
- Appreciate the importance of proper implementation

---

## Support

For questions or issues:
1. Check README.md for detailed documentation
2. Review code comments and docstrings
3. Consult course materials
4. Contact instructor

---

**Enjoy exploring RSA security!** 🔐

