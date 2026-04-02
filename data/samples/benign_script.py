"""
Benign script for baseline testing
Performs simple calculations with minimal system interaction
"""

import time
import math

def benign_operations():
    """Perform benign operations for baseline comparison"""
    print("✅ Benign Script Started")
    print("=" * 50)
    print("Performing harmless calculations...\n")
    
    # Simple calculations
    print("[1] Mathematical operations...")
    results = []
    for i in range(10):
        result = math.sqrt(i ** 2 + i)
        results.append(result)
        time.sleep(0.1)
    
    print(f"✅ Completed {len(results)} calculations")
    
    # String operations
    print("\n[2] String processing...")
    text = "SentinelAI Sandbox Testing"
    processed = text.upper().replace(" ", "_")
    print(f"Processed: {processed}")
    
    time.sleep(0.5)
    
    # List operations
    print("\n[3] Data structure operations...")
    data = [i * 2 for i in range(20)]
    filtered = [x for x in data if x % 4 == 0]
    print(f"Filtered {len(filtered)} items from {len(data)} total")
    
    print("\n✅ Benign operations complete!")
    print("📊 Expected behavior: Minimal events, no risk indicators")

if __name__ == "__main__":
    benign_operations()
