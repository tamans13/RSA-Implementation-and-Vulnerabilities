#!/usr/bin/env python3
"""
Convenient script to run various project components
"""

import sys
import subprocess
from pathlib import Path


def print_menu():
    """Display main menu"""
    print("\n" + "=" * 60)
    print("  RSA CRYPTOGRAPHY PROJECT - LAUNCHER")
    print("=" * 60)
    print("\n1. Run Standard RSA Demo")
    print("2. Run Small Primes Attack Demo")
    print("3. Run Small Public Exponent (e) Attack Demo")
    print("4. Run Common Modulus Attack Demo")
    print("5. Run Small Private Exponent (d) Attack Demo")
    print("6. Run Broadcast Attack Demo (Same e, Different n)")
    print("7. Run Bad RNG Attack Demo (Duplicate/Low Entropy)")
    print("8. Run All Tests")
    print("9. Run Individual Tests")
    print("\n0. Exit")
    print("\n" + "=" * 60)


def run_script(script_path):
    """Run a Python script"""
    try:
        subprocess.run([sys.executable, script_path], check=True)
    except subprocess.CalledProcessError as e:
        print(f"\nError running script: {e}")
    except KeyboardInterrupt:
        print("\n\nInterrupted by user.")


def main():
    """Main launcher"""
    project_root = Path(__file__).parent
    
    while True:
        print_menu()
        choice = input("Enter your choice (0-9): ").strip()
        
        if choice == "0":
            print("\nGoodbye!")
            break
        
        elif choice == "1":
            print("\n" + "=" * 60)
            print("Running Standard RSA Demo...")
            print("=" * 60)
            run_script(project_root / "demos" / "demo_standard_rsa.py")
        
        elif choice == "2":
            print("\n" + "=" * 60)
            print("Running Small Primes Attack Demo...")
            print("=" * 60)
            run_script(project_root / "demos" / "demo_small_primes.py")
        
        elif choice == "3":
            print("\n" + "=" * 60)
            print("Running Small Public Exponent (e) Attack Demo...")
            print("=" * 60)
            run_script(project_root / "demos" / "demo_low_exponent.py")
        
        elif choice == "4":
            print("\n" + "=" * 60)
            print("Running Common Modulus Attack Demo...")
            print("=" * 60)
            run_script(project_root / "demos" / "demo_common_modulus.py")
        
        elif choice == "5":
            print("\n" + "=" * 60)
            print("Running Small Private Exponent (d) Attack Demo...")
            print("=" * 60)
            run_script(project_root / "demos" / "demo_wiener.py")
        
        elif choice == "6":
            print("\n" + "=" * 60)
            print("Running Broadcast Attack Demo...")
            print("=" * 60)
            run_script(project_root / "demos" / "demo_broadcast.py")
        
        elif choice == "7":
            print("\n" + "=" * 60)
            print("Running Bad RNG Attack Demo...")
            print("=" * 60)
            run_script(project_root / "demos" / "demo_bad_rng.py")
        
        elif choice == "8":
            print("\n" + "=" * 60)
            print("Running All Tests...")
            print("=" * 60)
            run_script(project_root / "tests" / "test_all.py")
        
        elif choice == "9":
            print("\n" + "=" * 60)
            print("Test Menu:")
            print("  1. Math Utils Tests")
            print("  2. RSA Standard Tests")
            print("  3. Attack Tests")
            print("=" * 60)
            test_choice = input("Enter test choice (1-3): ").strip()
            
            test_files = {
                "1": "test_math_utils.py",
                "2": "test_rsa_standard.py",
                "3": "test_attacks.py"
            }
            
            if test_choice in test_files:
                run_script(project_root / "tests" / test_files[test_choice])
            else:
                print("Invalid choice!")
        
        else:
            print("\nInvalid choice! Please enter 0-9.")
        
        input("\nPress Enter to continue...")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nExiting...")
    except Exception as e:
        print(f"\nError: {e}")
        sys.exit(1)

