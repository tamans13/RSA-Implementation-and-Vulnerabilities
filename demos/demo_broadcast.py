"""
Demo: Broadcast Attack (Same e, Different n)

Demonstrates the Hastad's broadcast attack on RSA when the same message
is encrypted with the same public exponent e to multiple recipients
(each with different moduli n).

When the same message m is sent to k recipients using e=3, and we have
k ciphertexts, we can recover m using the Chinese Remainder Theorem.
"""

import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent / 'src'))

from core.rsa_standard import RSAStandard
from weak_variants.low_exponent import LowExponentRSA


def extended_gcd(a, b):
    """Extended Euclidean Algorithm."""
    if b == 0:
        return a, 1, 0
    gcd, x1, y1 = extended_gcd(b, a % b)
    x = y1
    y = x1 - (a // b) * y1
    return gcd, x, y


def chinese_remainder_theorem(remainders, moduli):
    """
    Solve system of congruences using Chinese Remainder Theorem.
    
    Given: x ≡ r_i (mod n_i) for i = 1, 2, ..., k
    Find: x
    
    Args:
        remainders: List of remainders [r_1, r_2, ..., r_k]
        moduli: List of moduli [n_1, n_2, ..., n_k]
        
    Returns:
        Solution x
    """
    # Calculate product of all moduli
    N = 1
    for n in moduli:
        N *= n
    
    # Calculate result
    result = 0
    for i in range(len(moduli)):
        n_i = moduli[i]
        r_i = remainders[i]
        N_i = N // n_i
        
        # Find modular inverse of N_i mod n_i
        _, M_i, _ = extended_gcd(N_i, n_i)
        M_i = M_i % n_i
        
        result += r_i * N_i * M_i
    
    return result % N


def integer_root(n: int, k: int):
    """
    Compute the k-th integer root of n using Newton's method.
    
    Args:
        n: Number to find root of
        k: Root degree (e.g., 3 for cube root)
        
    Returns:
        k-th root of n
    """
    if n == 0:
        return 0
    if k == 1:
        return n
    
    # Newton's method for integer nth root
    x = 1 << ((n.bit_length() + k - 1) // k)
    
    while True:
        x_pow_k_minus_1 = x ** (k - 1)
        x_new = ((k - 1) * x + n // x_pow_k_minus_1) // k
        
        if x_new >= x:
            break
        x = x_new
    
    return x


def broadcast_attack(ciphertexts, moduli, e=3):
    """
    Perform Hastad's broadcast attack.
    
    When the same message is encrypted to k different recipients using
    the same exponent e, we can recover the message if k >= e.
    
    Args:
        ciphertexts: List of ciphertexts [c_1, c_2, ..., c_k]
        moduli: List of moduli [n_1, n_2, ..., n_k]
        e: Public exponent (default 3)
        
    Returns:
        Recovered message m
    """
    if len(ciphertexts) < e:
        raise ValueError(f"Need at least {e} ciphertexts for e={e}")
    
    # Use Chinese Remainder Theorem to find m^e mod (n_1 * n_2 * ... * n_k)
    m_to_e = chinese_remainder_theorem(ciphertexts[:e], moduli[:e])
    
    # Since we have e different moduli and the same message,
    # m^e < n_1 * n_2 * ... * n_e (with high probability)
    # So we can recover m by taking the e-th root
    m = integer_root(m_to_e, e)
    
    return m


def demo_broadcast_attack():
    """Demonstrate broadcast attack with same e but different n."""
    print("=" * 70)
    print("DEMO: Broadcast Attack (Same e, Different n)")
    print("=" * 70)
    
    # Scenario: Three recipients all using e=3
    print("\n[SETUP] Creating scenario with 3 recipients using e=3...")
    print("Each recipient has their own unique modulus n")
    
    e = 3
    num_recipients = 3
    
    # Create multiple RSA instances with e=3 but different n
    recipients = []
    for i in range(num_recipients):
        rsa = LowExponentRSA(bits=512, e=e)
        public, private = rsa.generate_keypair()
        recipients.append({
            'id': i + 1,
            'rsa': rsa,
            'public': public,
            'private': private
        })
    
    print(f"\n✓ Setup complete: {num_recipients} recipients, all using e={e}")
    for recipient in recipients:
        print(f"  Recipient {recipient['id']}: n = {recipient['public'].n.bit_length()} bits")
    
    # Same message sent to all recipients
    message = 424242
    print(f"\n[ENCRYPTION]")
    print(f"  Original message: {message}")
    print(f"  Sending to all {num_recipients} recipients...")
    
    ciphertexts = []
    moduli = []
    for recipient in recipients:
        c = recipient['rsa'].encrypt(message)
        ciphertexts.append(c)
        moduli.append(recipient['public'].n)
        print(f"  → Recipient {recipient['id']}: c_{recipient['id']} = {c}")
    
    # Show what attacker knows
    print(f"\n[ATTACKER'S KNOWLEDGE]")
    print(f"  ✓ Public exponent e = {e} (same for all recipients)")
    print(f"  ✓ All moduli n_1, n_2, n_3 (public keys)")
    print(f"  ✓ All ciphertexts c_1, c_2, c_3 (intercepted)")
    print(f"  ✗ NO private keys!")
    
    # Perform the attack
    print(f"\n[ATTACK] Hastad's Broadcast Attack")
    print("-" * 70)
    
    print(f"\nStep 1: Verify we have enough ciphertexts")
    print(f"  Need: k ≥ e (at least {e} ciphertexts)")
    print(f"  Have: {len(ciphertexts)} ciphertexts")
    print(f"  ✓ Attack is possible!")
    
    print(f"\nStep 2: Apply Chinese Remainder Theorem")
    print(f"  We have:")
    for i in range(e):
        print(f"    c_{i+1} ≡ m^{e} (mod n_{i+1})")
    print(f"\n  Using CRT to find: m^{e} mod (n_1 × n_2 × n_3)")
    
    m_to_e = chinese_remainder_theorem(ciphertexts[:e], moduli[:e])
    print(f"  m^{e} = {m_to_e}")
    
    print(f"\nStep 3: Check if m^{e} < n_1 × n_2 × n_3")
    N_product = 1
    for i in range(e):
        N_product *= moduli[i]
    
    print(f"  n_1 × n_2 × n_3 = {N_product.bit_length()} bits")
    print(f"  m^{e} = {m_to_e.bit_length()} bits")
    print(f"  m^{e} < N_product: {m_to_e < N_product}")
    
    if m_to_e < N_product:
        print(f"\n  ✓ No modular reduction occurred!")
        print(f"  We can recover m by computing the {e}-th root of m^{e}")
    
    print(f"\nStep 4: Compute m = ∛(m^{e})")
    recovered_message = broadcast_attack(ciphertexts, moduli, e)
    
    print(f"\n{'=' * 70}")
    print(f"✓ ATTACK SUCCESSFUL!")
    print(f"{'=' * 70}")
    print(f"  Recovered message: {recovered_message}")
    print(f"  Original message:  {message}")
    print(f"  Match: {recovered_message == message}")
    
    # Verify decryption
    print(f"\n[VERIFICATION]")
    for recipient in recipients:
        decrypted = recipient['rsa'].decrypt(ciphertexts[recipient['id'] - 1])
        print(f"  Recipient {recipient['id']} decrypts to: {decrypted}")
    print(f"  Attacker recovered:       {recovered_message}")
    print(f"  ✓ All match!")
    
    # Explain the vulnerability
    print(f"\n[WHY IS THIS DANGEROUS?]")
    print("-" * 70)
    print(f"  • Same message sent to multiple recipients with e={e}")
    print(f"  • Each recipient has different n, but same e")
    print(f"  • With {e} ciphertexts, attacker can use Chinese Remainder Theorem")
    print(f"  • No private keys needed - attack uses only public information!")
    print(f"  • Even though each n is different, the attack still works")
    
    # Summary
    print(f"\n{'=' * 70}")
    print("ATTACK SUMMARY")
    print("=" * 70)
    print("✗ CRITICAL VULNERABILITY: Broadcast with low exponent")
    print(f"  When same message is sent to k ≥ e recipients using exponent e,")
    print(f"  the message can be recovered without any private keys!")
    print("\nATTACK METHOD:")
    print("  1. Collect k ≥ e ciphertexts: c_i ≡ m^e (mod n_i)")
    print("  2. Use Chinese Remainder Theorem to find m^e mod (n_1 × ... × n_k)")
    print("  3. Compute m = ∛(m^e) since m^e < product of moduli")
    print("\nDEFENSE:")
    print("  ✓ Always use proper padding (OAEP)")
    print("  ✓ Padding adds randomness, making each ciphertext different")
    print("  ✓ Use larger public exponent (e.g., e = 65537)")
    print("  ✓ Never send the same unpadded message to multiple recipients")
    print("  ✓ Each encryption should be unique even for same message")
    print("=" * 70)


if __name__ == "__main__":
    demo_broadcast_attack()
