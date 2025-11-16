#!/usr/bin/env python3
"""
Setup Verification Script

Checks that all dependencies are installed and the project is ready to run.
"""

import sys
from pathlib import Path


def check_python_version():
    """Check Python version"""
    print("Checking Python version...", end=" ")
    version = sys.version_info
    if version.major >= 3 and version.minor >= 6:
        print(f"✓ Python {version.major}.{version.minor}.{version.micro}")
        return True
    else:
        print(f"✗ Python {version.major}.{version.minor} (need 3.6+)")
        return False


def check_dependencies():
    """Check required dependencies"""
    print("\nChecking dependencies:")
    
    dependencies = {
        'sympy': 'sympy',
        'numpy': 'numpy',
        'matplotlib': 'matplotlib',
        'Crypto': 'pycryptodome'
    }
    
    optional = {
        'gmpy2': 'gmpy2'
    }
    
    all_good = True
    
    # Check required
    for module, package in dependencies.items():
        try:
            __import__(module)
            print(f"  ✓ {package}")
        except ImportError:
            print(f"  ✗ {package} - REQUIRED")
            all_good = False
    
    # Check optional
    for module, package in optional.items():
        try:
            __import__(module)
            print(f"  ✓ {package} (optional)")
        except ImportError:
            print(f"  ⚠ {package} - Optional but recommended")
    
    return all_good


def check_project_structure():
    """Check project files exist"""
    print("\nChecking project structure:")
    
    project_root = Path(__file__).parent
    
    required_paths = [
        'src/core/math_utils.py',
        'src/core/rsa_standard.py',
        'src/weak_variants/small_primes.py',
        'src/attacks/factorization.py',
        'demos/demo_presentation.py',
        'tests/test_all.py'
    ]
    
    all_good = True
    
    for path in required_paths:
        full_path = project_root / path
        if full_path.exists():
            print(f"  ✓ {path}")
        else:
            print(f"  ✗ {path} - MISSING")
            all_good = False
    
    return all_good


def quick_functionality_test():
    """Run quick functionality test"""
    print("\nRunning quick functionality test:")
    
    try:
        # Add src to path
        sys.path.insert(0, str(Path(__file__).parent / 'src'))
        
        # Test math utils
        print("  Testing math utilities...", end=" ")
        from core.math_utils import gcd, is_prime
        assert gcd(48, 18) == 6
        assert is_prime(17)
        print("✓")
        
        # Test key generation
        print("  Testing key generation...", end=" ")
        from core.key_generation import generate_keypair
        pub, priv = generate_keypair(bits=256)
        assert pub.n == priv.n
        print("✓")
        
        # Test encryption
        print("  Testing encryption...", end=" ")
        from core.rsa_standard import RSAStandard
        rsa = RSAStandard(bits=256)
        pub, priv = rsa.generate_keypair()
        msg = 42
        ct = rsa.encrypt(msg, pub)
        pt = rsa.decrypt(ct, priv)
        assert msg == pt
        print("✓")
        
        return True
        
    except Exception as e:
        print(f"\n  ✗ Error: {e}")
        return False


def main():
    """Main verification"""
    print("\n" + "=" * 60)
    print("  RSA CRYPTOGRAPHY PROJECT - SETUP VERIFICATION")
    print("=" * 60)
    
    results = []
    
    # Check Python
    results.append(check_python_version())
    
    # Check dependencies
    results.append(check_dependencies())
    
    # Check structure
    results.append(check_project_structure())
    
    # Quick test
    results.append(quick_functionality_test())
    
    # Summary
    print("\n" + "=" * 60)
    if all(results):
        print("  ✓ ALL CHECKS PASSED - PROJECT READY!")
        print("=" * 60)
        print("\nNext steps:")
        print("  1. Run main demo: python demos/demo_presentation.py")
        print("  2. Run tests: python tests/test_all.py")
        print("  3. Use launcher: python run.py")
        print("\nSee QUICKSTART.md for more information.")
    else:
        print("  ✗ SOME CHECKS FAILED")
        print("=" * 60)
        print("\nPlease fix the issues above:")
        print("  1. Install missing dependencies: pip install -r requirements.txt")
        print("  2. Ensure all project files are present")
        print("  3. Use Python 3.6 or higher")
    
    print("\n" + "=" * 60 + "\n")
    
    return all(results)


if __name__ == "__main__":
    try:
        success = main()
        sys.exit(0 if success else 1)
    except KeyboardInterrupt:
        print("\n\nVerification interrupted.")
        sys.exit(1)
    except Exception as e:
        print(f"\n\nError during verification: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

