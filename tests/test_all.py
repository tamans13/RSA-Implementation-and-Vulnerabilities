"""
Run all tests
"""

import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent / 'src'))

from test_math_utils import run_all_tests as test_math
from test_rsa_standard import run_all_tests as test_rsa
from test_attacks import run_all_tests as test_attacks


def run_all_tests():
    """Run complete test suite"""
    print("\n" + "█" * 70)
    print("█" + " " * 68 + "█")
    print("█" + "  RSA CRYPTOGRAPHY - COMPLETE TEST SUITE".center(68) + "█")
    print("█" + " " * 68 + "█")
    print("█" * 70)
    
    try:
        # Test math utilities
        test_math()
        
        # Test standard RSA
        test_rsa()
        
        # Test attacks
        test_attacks()
        
        # Summary
        print("\n" + "█" * 70)
        print("█" + " " * 68 + "█")
        print("█" + "  ALL TESTS PASSED ✓".center(68) + "█")
        print("█" + " " * 68 + "█")
        print("█" * 70 + "\n")
        
        return True
    
    except AssertionError as e:
        print(f"\n✗ Test failed: {e}")
        return False
    except Exception as e:
        print(f"\n✗ Error during testing: {e}")
        import traceback
        traceback.print_exc()
        return False


if __name__ == "__main__":
    success = run_all_tests()
    sys.exit(0 if success else 1)

