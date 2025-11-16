"""
Demo: Small Primes Attack

Demonstrates factorization attacks on RSA with small primes.
"""

import sys
import time
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent / 'src'))

from weak_variants.small_primes import SmallPrimesRSA
from attacks.factorization import trial_division_timed, fermats_factorization_timed
from attacks.pollard_rho import pollards_rho_timed
from attacks.factorization import attack_rsa_key


def demo_small_primes_attack():
    """Demonstrate attacks on RSA with small primes."""
    print("=" * 70)
    print("DEMO: Factorization Attack on Small Primes")
    print("=" * 70)
    
    # Scenario 1: Very small primes (32-bit)
    print("\n[SCENARIO 1] Very Small Primes (32-bit)")
    print("-" * 70)
    
    rsa = SmallPrimesRSA(prime_bits=32)
    public, private = rsa.generate_keypair()
    
    params = rsa.get_parameters()
    print(f"Generated RSA key:")
    print(f"  p = {params['p']}")
    print(f"  q = {params['q']}")
    print(f"  n = {params['n']}")
    print(f"  n bits: {params['n_bits']}")
    
    # Encrypt a message
    message = 12345
    ciphertext = rsa.encrypt(message)
    print(f"\nEncrypted message: {message}")
    print(f"Ciphertext: {ciphertext}")
    
    # Attack with trial division
    print("\nAttempting TRIAL DIVISION attack (increasing limit)...")
    # Increase limit substantially as requested. Note: for 32-bit primes this may still be impractical.
    result = trial_division_timed(params['n'], limit=100_000_000)
    
    if result['success']:
        p_found, q_found = result['factors']
        print(f"✓ ATTACK SUCCESSFUL!")
        print(f"  Found p = {p_found}")
        print(f"  Found q = {q_found}")
        print(f"  Time: {result['time_seconds']:.6f} seconds")
        print(f"  Verification: {p_found * q_found == params['n']}")
        
        # Now decrypt using recovered factors
        from core.math_utils import euler_phi, mod_inverse
        phi_n = euler_phi(p_found, q_found)
        d_recovered = mod_inverse(params['e'], phi_n)
        
        decrypted = pow(ciphertext, d_recovered, params['n'])
        print(f"\nUsing recovered key to decrypt:")
        print(f"  Decrypted: {decrypted}")
        print(f"  ✓ Match: {decrypted == message}")
    else:
        print("✗ Attack did not find factors within the higher limit (100,000,000).")
        print(f"  Time: {result['time_seconds']:.6f} seconds")
        print("  Note: For 32-bit primes, naive trial division remains slow unless you search near √n.")

        # Since you can afford ~10 seconds, try Pollard's Rho (much faster than trial division)
        print("\n→ Trying Pollard's Rho for up to 10 seconds...")
        rho = pollards_rho_timed(params['n'], time_budget_seconds=10.0, max_iterations_per_restart=200000)
        if rho['success']:
            p_found, q_found = rho['factors']
            print(f"  ✓ Pollard's Rho success: {p_found} × {q_found}")
            print(f"    Time: {rho['time_seconds']:.6f} s, restarts: {rho['restarts']}")

            # Now decrypt using recovered factors
            from core.math_utils import euler_phi, mod_inverse
            phi_n = euler_phi(p_found, q_found)
            d_recovered = mod_inverse(params['e'], phi_n)
            decrypted = pow(ciphertext, d_recovered, params['n'])
            print(f"\nUsing recovered key to decrypt (Pollard's Rho):")
            print(f"  Decrypted: {decrypted}")
            print(f"  ✓ Match: {decrypted == message}")
        else:
            print("  ✗ Pollard's Rho did not find a factor within 10 seconds.")
            # Provide a quick success path for demonstration purposes
            print("\n→ Switching to a smaller-prime demo (24-bit) to show a successful trial division quickly...")
            rsa_small = SmallPrimesRSA(prime_bits=24)
            rsa_small.generate_keypair()
            params_small = rsa_small.get_parameters()
            print(f"  New n bits: {params_small['n_bits']} (product of two 24-bit primes)")
            result_small = trial_division_timed(params_small['n'], limit=50_000_000)
            if result_small['success']:
                p_s, q_s = result_small['factors']
                print(f"  ✓ Success with smaller primes: {p_s} × {q_s}")
                print(f"    Time: {result_small['time_seconds']:.6f} seconds")
            else:
                print("  ✗ Unexpected: still no factors found in small-prime demo.")
    
    # Scenario 2: Close primes (Fermat's attack)
    print("\n\n[SCENARIO 2] Close Primes (128-bit)")
    print("-" * 70)
    
    rsa2 = SmallPrimesRSA(prime_bits=128, close_primes=True, gap_bits=8)
    public2, private2 = rsa2.generate_keypair()
    
    params2 = rsa2.get_parameters()
    print(f"Generated RSA key with close primes:")
    print(f"  p bits: {params2['p_bits']}")
    print(f"  q bits: {params2['q_bits']}")
    print(f"  n bits: {params2['n_bits']}")
    print(f"  |p - q| = {params2['prime_difference']}")
    print(f"  Gap bits: {params2['prime_difference'].bit_length()}")
    
    # Encrypt a message
    message2 = 98765
    ciphertext2 = rsa2.encrypt(message2)
    print(f"\nEncrypted message: {message2}")
    
    # Attack with Fermat's method
    print("\nAttempting FERMAT'S FACTORIZATION attack...")
    result2 = fermats_factorization_timed(params2['n'], max_iterations=100000)
    
    if result2['success']:
        p_found, q_found = result2['factors']
        print(f"✓ ATTACK SUCCESSFUL!")
        print(f"  Found factors: {p_found} × {q_found}")
        print(f"  Time: {result2['time_seconds']:.6f} seconds")
        print(f"  Iterations: {result2['max_iterations']}")
        
        # Decrypt
        from core.math_utils import euler_phi, mod_inverse
        phi_n = euler_phi(p_found, q_found)
        d_recovered = mod_inverse(params2['e'], phi_n)
        
        decrypted2 = pow(ciphertext2, d_recovered, params2['n'])
        print(f"\nUsing recovered key to decrypt:")
        print(f"  Decrypted: {decrypted2}")
        print(f"  ✓ Match: {decrypted2 == message2}")
    else:
        print("✗ Fermat's factorization did not succeed within the iteration limit.")
        print(f"  Tried iterations: {result2['max_iterations']}")
        print(f"  Time: {result2['time_seconds']:.6f} seconds")
    
    # Summary
    print("\n" + "=" * 70)
    print("ATTACK SUMMARY")
    print("=" * 70)
    print("✗ VULNERABILITY: Small primes are easily factored")
    print("✗ VULNERABILITY: Close primes are vulnerable to Fermat's method")
    print("\nDEFENSE:")
    print("  ✓ Use large primes (≥1024 bits each for 2048-bit keys)")
    print("  ✓ Ensure |p - q| is large (not close together)")
    print("  ✓ Use cryptographically secure random number generation")
    print("=" * 70)


if __name__ == "__main__":
    demo_small_primes_attack()

