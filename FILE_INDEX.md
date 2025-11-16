# Complete File Index

## Documentation Files (4)
- `README.md` - Complete project documentation
- `QUICKSTART.md` - Quick start guide  
- `PROJECT_SUMMARY.md` - Project overview and summary
- `FILE_INDEX.md` - This file (complete file listing)

## Configuration Files (1)
- `requirements.txt` - Python dependencies

## Utility Scripts (2)
- `run.py` - Interactive launcher for demos and tests
- `verify_setup.py` - Setup verification script

## Source Code (18 files)

### Core RSA Implementation (3 + 1 init)
- `src/__init__.py`
- `src/core/__init__.py`
- `src/core/math_utils.py` - Number theory utilities (GCD, mod inverse, primality)
- `src/core/key_generation.py` - RSA key generation
- `src/core/rsa_standard.py` - Secure RSA encryption/decryption

### Weak Variants (4 + 1 init)
- `src/weak_variants/__init__.py`
- `src/weak_variants/small_primes.py` - Small/close primes RSA
- `src/weak_variants/low_exponent.py` - Low exponent (e=3) RSA
- `src/weak_variants/common_modulus.py` - Shared modulus RSA
- `src/weak_variants/small_d.py` - Small private exponent RSA

### Attack Implementations (4 + 1 init)
- `src/attacks/__init__.py`
- `src/attacks/factorization.py` - Trial division & Fermat's method
- `src/attacks/low_exponent_attack.py` - Cube root attack
- `src/attacks/common_modulus_attack.py` - Bezout's identity attack
- `src/attacks/wiener_attack.py` - Continued fractions attack

### Utilities (3 + 1 init)
- `src/utils/__init__.py`
- `src/utils/prime_generator.py` - Prime number generation
- `src/utils/benchmarking.py` - Performance benchmarking
- `src/utils/visualization.py` - Results visualization

## Demonstration Scripts (5)
- `demos/demo_standard_rsa.py` - Secure RSA demo
- `demos/demo_small_primes.py` - Factorization attack demo
- `demos/demo_low_exponent.py` - Low exponent attack demo
- `demos/demo_common_modulus.py` - Common modulus attack demo
- `demos/demo_presentation.py` - **Main 8-minute presentation**

## Test Suite (4)
- `tests/test_math_utils.py` - Math utilities tests
- `tests/test_rsa_standard.py` - Standard RSA tests
- `tests/test_attacks.py` - Attack verification tests
- `tests/test_all.py` - Complete test runner

---

## Total Files: 34

### By Category:
- Documentation: 4
- Configuration: 1
- Utility Scripts: 2
- Source Code: 18 (including 5 __init__.py)
- Demonstrations: 5
- Tests: 4

### By Type:
- Python files (.py): 29
- Markdown files (.md): 4
- Text files (.txt): 1

---

## Key Entry Points

### For Users:
1. **Quick Start:** `QUICKSTART.md`
2. **Main Demo:** `python demos/demo_presentation.py`
3. **Interactive:** `python run.py`
4. **Verify Setup:** `python verify_setup.py`

### For Developers:
1. **Core API:** `src/core/`
2. **Attacks:** `src/attacks/`
3. **Tests:** `tests/test_all.py`

### For Learning:
1. **Overview:** `README.md`
2. **Summary:** `PROJECT_SUMMARY.md`
3. **Examples:** `demos/` directory

---

## Module Dependencies

```
demos/
  └─ depends on → src/

src/
  ├─ core/ (standalone)
  ├─ weak_variants/ → core/
  ├─ attacks/ → core/, weak_variants/
  └─ utils/ → core/

tests/
  └─ depends on → src/
```

---

## Lines of Code Summary

| Component | Files | Est. Lines |
|-----------|-------|------------|
| Core modules | 3 | ~1,200 |
| Weak variants | 4 | ~800 |
| Attacks | 4 | ~1,000 |
| Utils | 3 | ~600 |
| Demos | 5 | ~1,200 |
| Tests | 4 | ~400 |
| Scripts | 2 | ~200 |
| **Total** | **25** | **~5,400** |

---

## Quick Reference

### Running Demos
```bash
python demos/demo_presentation.py      # Main demo (8 min)
python demos/demo_standard_rsa.py      # Secure RSA
python demos/demo_small_primes.py      # Factorization
python demos/demo_low_exponent.py      # Low exponent
python demos/demo_common_modulus.py    # Common modulus
```

### Running Tests
```bash
python tests/test_all.py               # All tests
python tests/test_math_utils.py        # Math only
python tests/test_rsa_standard.py      # RSA only
python tests/test_attacks.py           # Attacks only
```

### Using Modules
```python
# Example: Import and use
from src.core.rsa_standard import RSAStandard
from src.attacks.factorization import trial_division

# Or use the launcher
python run.py  # Interactive menu
```

---

Last Updated: November 2024  
Project Status: ✅ Complete

