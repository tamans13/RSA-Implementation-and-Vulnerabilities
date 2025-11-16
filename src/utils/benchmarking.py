"""
Benchmarking Utilities for RSA Attacks

Provides timing and performance measurement utilities for comparing
attack effectiveness across different RSA configurations.
"""

import time
import sys
from pathlib import Path
from typing import Callable, Dict, List, Any, Tuple
from dataclasses import dataclass

sys.path.append(str(Path(__file__).parent.parent))


@dataclass
class BenchmarkResult:
    """Container for benchmark results"""
    name: str
    success: bool
    time_seconds: float
    iterations: int = 1
    metadata: Dict[str, Any] = None
    
    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}
    
    @property
    def avg_time(self):
        """Average time per iteration"""
        return self.time_seconds / self.iterations if self.iterations > 0 else 0
    
    def __str__(self):
        status = "✓" if self.success else "✗"
        return (f"{status} {self.name}: {self.time_seconds:.6f}s "
                f"({self.iterations} iter, {self.avg_time:.6f}s avg)")


class Benchmark:
    """Benchmarking utility class"""
    
    def __init__(self, name: str = "Benchmark"):
        """
        Initialize benchmark.
        
        Args:
            name: Name of benchmark suite
        """
        self.name = name
        self.results: List[BenchmarkResult] = []
    
    def run(self, func: Callable, name: str, *args, **kwargs) -> BenchmarkResult:
        """
        Run a single benchmark.
        
        Args:
            func: Function to benchmark
            name: Name of this benchmark
            *args: Arguments to pass to func
            **kwargs: Keyword arguments to pass to func
            
        Returns:
            BenchmarkResult object
        """
        start_time = time.time()
        
        try:
            result = func(*args, **kwargs)
            elapsed = time.time() - start_time
            
            # Determine success
            if isinstance(result, dict):
                success = result.get('success', True)
                metadata = result
            else:
                success = result is not None
                metadata = {'result': result}
            
            bench_result = BenchmarkResult(
                name=name,
                success=success,
                time_seconds=elapsed,
                metadata=metadata
            )
        
        except Exception as e:
            elapsed = time.time() - start_time
            bench_result = BenchmarkResult(
                name=name,
                success=False,
                time_seconds=elapsed,
                metadata={'error': str(e)}
            )
        
        self.results.append(bench_result)
        return bench_result
    
    def run_multiple(self, func: Callable, name: str, iterations: int,
                    *args, **kwargs) -> BenchmarkResult:
        """
        Run benchmark multiple times.
        
        Args:
            func: Function to benchmark
            name: Name of benchmark
            iterations: Number of times to run
            *args: Arguments to pass to func
            **kwargs: Keyword arguments to pass to func
            
        Returns:
            BenchmarkResult with averaged results
        """
        start_time = time.time()
        success_count = 0
        
        for _ in range(iterations):
            try:
                result = func(*args, **kwargs)
                if isinstance(result, dict):
                    if result.get('success', True):
                        success_count += 1
                elif result is not None:
                    success_count += 1
            except:
                pass
        
        elapsed = time.time() - start_time
        
        bench_result = BenchmarkResult(
            name=name,
            success=success_count > 0,
            time_seconds=elapsed,
            iterations=iterations,
            metadata={'success_count': success_count, 'success_rate': success_count / iterations}
        )
        
        self.results.append(bench_result)
        return bench_result
    
    def print_results(self):
        """Print all benchmark results"""
        print(f"\n{self.name} Results")
        print("=" * 60)
        
        for result in self.results:
            print(result)
        
        print("\nSummary:")
        total_time = sum(r.time_seconds for r in self.results)
        success_count = sum(1 for r in self.results if r.success)
        print(f"  Total time: {total_time:.6f}s")
        print(f"  Successful: {success_count}/{len(self.results)}")
        print(f"  Success rate: {success_count/len(self.results)*100:.1f}%")
    
    def get_summary(self) -> dict:
        """
        Get benchmark summary.
        
        Returns:
            Dictionary with summary statistics
        """
        if not self.results:
            return {}
        
        return {
            'name': self.name,
            'total_benchmarks': len(self.results),
            'successful': sum(1 for r in self.results if r.success),
            'failed': sum(1 for r in self.results if not r.success),
            'total_time': sum(r.time_seconds for r in self.results),
            'avg_time': sum(r.time_seconds for r in self.results) / len(self.results),
            'fastest': min(self.results, key=lambda r: r.time_seconds),
            'slowest': max(self.results, key=lambda r: r.time_seconds),
        }


def compare_attacks(configs: List[Dict]) -> Dict:
    """
    Compare multiple attack configurations.
    
    Args:
        configs: List of config dicts with 'name', 'func', 'args', 'kwargs'
        
    Returns:
        Dictionary with comparison results
    """
    results = []
    
    print("\nComparing Attack Configurations")
    print("=" * 60)
    
    for config in configs:
        name = config['name']
        func = config['func']
        args = config.get('args', ())
        kwargs = config.get('kwargs', {})
        
        print(f"\nTesting: {name}")
        
        start_time = time.time()
        try:
            result = func(*args, **kwargs)
            elapsed = time.time() - start_time
            
            success = result.get('success', False) if isinstance(result, dict) else result is not None
            
            results.append({
                'name': name,
                'success': success,
                'time': elapsed,
                'result': result
            })
            
            status = "✓ Success" if success else "✗ Failed"
            print(f"  {status} in {elapsed:.6f}s")
        
        except Exception as e:
            elapsed = time.time() - start_time
            results.append({
                'name': name,
                'success': False,
                'time': elapsed,
                'error': str(e)
            })
            print(f"  ✗ Error: {e}")
    
    # Print comparison
    print("\n" + "=" * 60)
    print("Comparison Summary")
    print("=" * 60)
    
    # Sort by time
    sorted_results = sorted(results, key=lambda r: r['time'])
    
    for i, r in enumerate(sorted_results, 1):
        status = "✓" if r['success'] else "✗"
        print(f"{i}. {status} {r['name']}: {r['time']:.6f}s")
    
    return {
        'results': results,
        'fastest': sorted_results[0] if sorted_results else None,
        'slowest': sorted_results[-1] if sorted_results else None
    }


def time_function(func: Callable, *args, **kwargs) -> Tuple[Any, float]:
    """
    Time a single function call.
    
    Args:
        func: Function to time
        *args: Arguments
        **kwargs: Keyword arguments
        
    Returns:
        Tuple of (result, elapsed_time)
    """
    start_time = time.time()
    result = func(*args, **kwargs)
    elapsed = time.time() - start_time
    return result, elapsed


if __name__ == "__main__":
    print("Benchmarking Utilities Demo")
    print("=" * 60)
    
    # Demo benchmark
    bench = Benchmark("Demo Benchmark")
    
    # Benchmark some simple operations
    bench.run(lambda x: x ** 2, "Square", 12345)
    bench.run(lambda x: x ** x, "Power", 100)
    bench.run(lambda: time.sleep(0.01), "Sleep 10ms")
    
    bench.print_results()

