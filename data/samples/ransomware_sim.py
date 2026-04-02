"""
Safe simulated ransomware for testing sandbox detection
Simulates ransomware file encryption behavior without actual harm
"""

import time
from pathlib import Path
import tempfile
from datetime import datetime

def simulate_ransomware():
    """Simulate ransomware file encryption behavior"""
    print("🔒 Ransomware Simulator Started")
    print("=" * 50)
    print("⚠️  SAFE MODE: No actual encryption will occur")
    print()
    
    # Create test directory with dummy files in the current (monitored) directory
    print("[1] Creating test environment...")
    test_dir = Path("./sentinel_ransomware_test")
    test_dir.mkdir(exist_ok=True)
    
    # Create dummy files to "encrypt"
    print("[2] Creating dummy files...")
    dummy_files = []
    for i in range(15):
        file_path = test_dir / f"document_{i}.txt"
        file_path.write_text(f"Important document {i}\nCreated: {datetime.now()}\n")
        dummy_files.append(file_path)
    
    print(f"✅ Created {len(dummy_files)} dummy files")
    time.sleep(1)
    
    # Simulate rapid file "encryption" (just rename)
    print("\n[3] Simulating file encryption (rapid file modifications)...")
    print("🚨 FILE WRITE BURST INCOMING!")
    
    encrypted_count = 0
    start_time = time.time()
    
    for file_path in dummy_files:
        # Simulate encryption by renaming
        encrypted_path = file_path.with_suffix('.encrypted')
        file_path.rename(encrypted_path)
        encrypted_count += 1
        
        # Very short delay to trigger burst detection
        time.sleep(0.05)
    
    elapsed = time.time() - start_time
    
    print(f"\n✅ 'Encrypted' {encrypted_count} files in {elapsed:.2f} seconds")
    print(f"📊 Rate: {encrypted_count/elapsed:.1f} files/second")
    
    # Create ransom note
    print("\n[4] Creating ransom note...")
    ransom_note = test_dir / "README_RANSOM.txt"
    ransom_note.write_text("""
    ⚠️  YOUR FILES HAVE BEEN ENCRYPTED ⚠️
    
    This is a SIMULATION for SentinelAI testing.
    No actual encryption occurred.
    
    To restore files, delete the test directory:
    {}
    """.format(test_dir))
    
    print(f"📄 Ransom note created: {ransom_note.name}")
    
    print(f"\n✅ Simulation complete!")
    print(f"📁 Test files in: {test_dir}")
    print(f"🧹 Cleanup: Delete {test_dir} to remove test files")

if __name__ == "__main__":
    simulate_ransomware()
