"""
Pollard's Rho Factorization

Efficient probabilistic algorithm for finding non-trivial factors of n.
Works well for 32- to 128-bit composites and is far faster than trial
division for large random factors.
"""

from __future__ import annotations

import math
import random
import time
from typing import Optional, Tuple


def _rho_cycle(n: int, x: int, c: int, max_steps: int) -> int:
    """Run one cycle of Pollard's rho with x_{i+1} = x_i^2 + c (mod n).

    Returns a non-trivial gcd if found, otherwise 1.
    """
    f = lambda v: (v * v + c) % n
    tortoise = x
    hare = f(x)

    for _ in range(max_steps):
        d = math.gcd(abs(hare - tortoise), n)
        if d == n:
            # cycle hit a trivial loop; caller should restart with new params
            return 1
        if d > 1:
            return d
        tortoise = f(tortoise)
        hare = f(f(hare))
    return 1


def pollards_rho(n: int, max_iterations: int = 100000, restarts: int = 5) -> Optional[int]:
    """Find a non-trivial factor of n using Pollard's rho.

    Returns a factor p (1 < p < n) or None if not found.
    """
    if n % 2 == 0:
        return 2
    if n <= 3:
        return None

    for _ in range(restarts):
        x = random.randrange(2, n - 1)
        c = random.randrange(1, n - 1)
        d = _rho_cycle(n, x, c, max_iterations)
        if d > 1 and d < n:
            return d
    return None


def pollards_rho_timed(n: int, time_budget_seconds: float = 10.0, max_iterations_per_restart: int = 50000) -> dict:
    """Time-budgeted Pollard's rho factorization.

    Tries multiple random restarts until time budget exhausted.
    Returns dict with success flag, factors, and time taken.
    """
    start = time.time()
    tries = 0

    if n % 2 == 0:
        return {
            'n': n,
            'n_bits': n.bit_length(),
            'method': 'pollards_rho',
            'success': True,
            'factors': (2, n // 2),
            'time_seconds': time.time() - start,
            'restarts': tries
        }

    while time.time() - start < time_budget_seconds:
        tries += 1
        x = random.randrange(2, n - 1)
        c = random.randrange(1, n - 1)
        d = _rho_cycle(n, x, c, max_iterations_per_restart)
        if 1 < d < n:
            p, q = (d, n // d)
            if p > q:
                p, q = q, p
            return {
                'n': n,
                'n_bits': n.bit_length(),
                'method': 'pollards_rho',
                'success': True,
                'factors': (p, q),
                'time_seconds': time.time() - start,
                'restarts': tries
            }

    return {
        'n': n,
        'n_bits': n.bit_length(),
        'method': 'pollards_rho',
        'success': False,
        'factors': None,
        'time_seconds': time.time() - start,
        'restarts': tries
    }
