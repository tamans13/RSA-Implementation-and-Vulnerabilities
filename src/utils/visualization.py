"""
Visualization Utilities for RSA Attack Demonstrations

Provides utilities for creating visual representations of attack results,
timing comparisons, and security analyses.
"""

import sys
from pathlib import Path
from typing import List, Dict, Any

# Optional imports - matplotlib may not be installed
try:
    import matplotlib.pyplot as plt
    import numpy as np
    MATPLOTLIB_AVAILABLE = True
except ImportError:
    MATPLOTLIB_AVAILABLE = False
    plt = None
    np = None

sys.path.append(str(Path(__file__).parent.parent))


def plot_attack_times(attack_results: List[Dict[str, Any]], 
                     save_path: str = None,
                     title: str = "Attack Execution Times"):
    """
    Create bar chart of attack execution times.
    
    Args:
        attack_results: List of dicts with 'name', 'time', 'success'
        save_path: Optional path to save figure
        title: Plot title
    """
    if not MATPLOTLIB_AVAILABLE:
        print("⚠ Matplotlib not installed - plotting unavailable")
        print("  Install with: pip install matplotlib")
        return
    
    names = [r['name'] for r in attack_results]
    times = [r.get('time', r.get('time_seconds', 0)) for r in attack_results]
    successes = [r.get('success', False) for r in attack_results]
    
    # Create colors based on success
    colors = ['green' if s else 'red' for s in successes]
    
    fig, ax = plt.subplots(figsize=(10, 6))
    bars = ax.bar(names, times, color=colors, alpha=0.7)
    
    ax.set_ylabel('Time (seconds)')
    ax.set_title(title)
    ax.set_xticks(range(len(names)))
    ax.set_xticklabels(names, rotation=45, ha='right')
    
    # Add value labels on bars
    for bar in bars:
        height = bar.get_height()
        ax.text(bar.get_x() + bar.get_width()/2., height,
                f'{height:.4f}s',
                ha='center', va='bottom', fontsize=9)
    
    # Add legend
    from matplotlib.patches import Patch
    legend_elements = [
        Patch(facecolor='green', alpha=0.7, label='Success'),
        Patch(facecolor='red', alpha=0.7, label='Failed')
    ]
    ax.legend(handles=legend_elements)
    
    plt.tight_layout()
    
    if save_path:
        plt.savefig(save_path, dpi=300, bbox_inches='tight')
        print(f"Plot saved to: {save_path}")
    
    plt.show()


def plot_key_size_comparison(bit_sizes: List[int],
                            attack_times: List[float],
                            attack_name: str = "Attack",
                            save_path: str = None):
    """
    Plot attack time vs key size.
    
    Args:
        bit_sizes: List of key sizes in bits
        attack_times: Corresponding attack times
        attack_name: Name of attack
        save_path: Optional path to save figure
    """
    fig, ax = plt.subplots(figsize=(10, 6))
    
    ax.plot(bit_sizes, attack_times, marker='o', linewidth=2, markersize=8)
    ax.set_xlabel('Key Size (bits)')
    ax.set_ylabel('Attack Time (seconds)')
    ax.set_title(f'{attack_name} Performance vs Key Size')
    ax.grid(True, alpha=0.3)
    
    # Log scale if times vary widely
    if max(attack_times) / min(attack_times) > 100:
        ax.set_yscale('log')
    
    plt.tight_layout()
    
    if save_path:
        plt.savefig(save_path, dpi=300, bbox_inches='tight')
        print(f"Plot saved to: {save_path}")
    
    plt.show()


def plot_success_rates(attack_configs: List[Dict[str, Any]],
                      save_path: str = None):
    """
    Plot success rates of different attack configurations.
    
    Args:
        attack_configs: List of dicts with 'name', 'attempts', 'successes'
        save_path: Optional path to save figure
    """
    names = [c['name'] for c in attack_configs]
    success_rates = [c['successes'] / c['attempts'] * 100 for c in attack_configs]
    
    fig, ax = plt.subplots(figsize=(10, 6))
    bars = ax.bar(names, success_rates, color='steelblue', alpha=0.7)
    
    ax.set_ylabel('Success Rate (%)')
    ax.set_title('Attack Success Rates')
    ax.set_ylim(0, 105)
    ax.set_xticks(range(len(names)))
    ax.set_xticklabels(names, rotation=45, ha='right')
    
    # Add value labels
    for bar in bars:
        height = bar.get_height()
        ax.text(bar.get_x() + bar.get_width()/2., height,
                f'{height:.1f}%',
                ha='center', va='bottom')
    
    # Add reference line at 100%
    ax.axhline(y=100, color='green', linestyle='--', alpha=0.5, label='100%')
    
    plt.tight_layout()
    
    if save_path:
        plt.savefig(save_path, dpi=300, bbox_inches='tight')
        print(f"Plot saved to: {save_path}")
    
    plt.show()


def plot_comparison_table(data: Dict[str, List[Any]],
                         save_path: str = None,
                         title: str = "Comparison Table"):
    """
    Create a table visualization for comparing results.
    
    Args:
        data: Dictionary with column names as keys and lists as values
        save_path: Optional path to save figure
        title: Table title
    """
    fig, ax = plt.subplots(figsize=(12, len(data[list(data.keys())[0]]) * 0.5 + 1))
    ax.axis('tight')
    ax.axis('off')
    
    # Create table
    table_data = [[str(val) for val in data[key]] for key in data.keys()]
    table = ax.table(cellText=list(map(list, zip(*table_data))),
                    colLabels=list(data.keys()),
                    cellLoc='center',
                    loc='center')
    
    table.auto_set_font_size(False)
    table.set_fontsize(10)
    table.scale(1, 2)
    
    # Style header
    for i in range(len(data)):
        table[(0, i)].set_facecolor('#4CAF50')
        table[(0, i)].set_text_props(weight='bold', color='white')
    
    # Alternate row colors
    for i in range(1, len(table_data[0]) + 1):
        for j in range(len(data)):
            if i % 2 == 0:
                table[(i, j)].set_facecolor('#f0f0f0')
    
    ax.set_title(title, fontsize=14, weight='bold', pad=20)
    
    plt.tight_layout()
    
    if save_path:
        plt.savefig(save_path, dpi=300, bbox_inches='tight')
        print(f"Table saved to: {save_path}")
    
    plt.show()


def create_attack_summary_plot(results: List[Dict[str, Any]],
                              save_path: str = None):
    """
    Create comprehensive summary plot with multiple subplots.
    
    Args:
        results: List of attack result dictionaries
        save_path: Optional path to save figure
    """
    fig, ((ax1, ax2), (ax3, ax4)) = plt.subplots(2, 2, figsize=(14, 10))
    fig.suptitle('RSA Attack Analysis Summary', fontsize=16, weight='bold')
    
    names = [r['name'] for r in results]
    times = [r.get('time', r.get('time_seconds', 0)) for r in results]
    successes = [r.get('success', False) for r in results]
    
    # 1. Attack Times
    colors = ['green' if s else 'red' for s in successes]
    ax1.bar(names, times, color=colors, alpha=0.7)
    ax1.set_ylabel('Time (seconds)')
    ax1.set_title('Attack Execution Times')
    ax1.tick_params(axis='x', rotation=45)
    
    # 2. Success/Failure Pie
    success_count = sum(successes)
    fail_count = len(successes) - success_count
    ax2.pie([success_count, fail_count],
           labels=['Success', 'Failed'],
           colors=['green', 'red'],
           autopct='%1.1f%%',
           startangle=90)
    ax2.set_title('Overall Success Rate')
    
    # 3. Time Distribution
    ax3.hist(times, bins=min(10, len(times)), color='steelblue', alpha=0.7, edgecolor='black')
    ax3.set_xlabel('Time (seconds)')
    ax3.set_ylabel('Frequency')
    ax3.set_title('Time Distribution')
    
    # 4. Individual Results
    y_pos = np.arange(len(names))
    ax4.barh(y_pos, times, color=colors, alpha=0.7)
    ax4.set_yticks(y_pos)
    ax4.set_yticklabels(names)
    ax4.set_xlabel('Time (seconds)')
    ax4.set_title('Results by Attack')
    ax4.invert_yaxis()
    
    plt.tight_layout()
    
    if save_path:
        plt.savefig(save_path, dpi=300, bbox_inches='tight')
        print(f"Summary plot saved to: {save_path}")
    
    plt.show()


def print_formatted_results(results: List[Dict[str, Any]],
                          title: str = "Attack Results"):
    """
    Print formatted results table to console.
    
    Args:
        results: List of result dictionaries
        title: Title for the results
    """
    print(f"\n{title}")
    print("=" * 80)
    
    # Print header
    print(f"{'Attack Name':<30} {'Status':<10} {'Time':<15} {'Details':<25}")
    print("-" * 80)
    
    # Print each result
    for r in results:
        name = r.get('name', 'Unknown')[:29]
        success = r.get('success', False)
        status = "✓ Success" if success else "✗ Failed"
        time_val = r.get('time', r.get('time_seconds', 0))
        time_str = f"{time_val:.6f}s"
        
        # Extract details
        details = []
        if 'method' in r:
            details.append(f"Method: {r['method']}")
        if 'n_bits' in r:
            details.append(f"{r['n_bits']} bits")
        
        details_str = ", ".join(details)[:24]
        
        print(f"{name:<30} {status:<10} {time_str:<15} {details_str:<25}")
    
    print("=" * 80)
    
    # Print summary
    total = len(results)
    successful = sum(1 for r in results if r.get('success', False))
    total_time = sum(r.get('time', r.get('time_seconds', 0)) for r in results)
    
    print(f"\nSummary: {successful}/{total} successful ({successful/total*100:.1f}%)")
    print(f"Total time: {total_time:.6f}s")
    print(f"Average time: {total_time/total:.6f}s")


if __name__ == "__main__":
    print("Visualization Utilities Demo")
    print("=" * 60)
    
    # Demo data
    demo_results = [
        {'name': 'Trial Division', 'time': 0.001, 'success': True},
        {'name': 'Fermat\'s Method', 'time': 0.002, 'success': True},
        {'name': 'Low Exponent', 'time': 0.0001, 'success': True},
        {'name': 'Common Modulus', 'time': 0.0005, 'success': True},
        {'name': 'Wiener\'s Attack', 'time': 0.003, 'success': True},
    ]
    
    print("\nFormatted Results:")
    print_formatted_results(demo_results, "Demo Attack Results")
    
    print("\n" + "=" * 60)
    print("Run with matplotlib backend to see plots!")

