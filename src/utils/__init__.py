"""Utility modules"""

from .prime_generator import generate_prime, generate_small_primes
from .benchmarking import Benchmark
from .visualization import print_formatted_results

__all__ = [
    'generate_prime',
    'generate_small_primes',
    'Benchmark',
    'print_formatted_results',
]

