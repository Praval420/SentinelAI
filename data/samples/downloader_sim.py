"""
Safe simulated downloader for testing sandbox detection
Simulates downloader malware behavior without actual harm
"""

import time
import requests
from pathlib import Path
import tempfile
from datetime import datetime

def simulate_downloader():
    """Simulate downloader malware behavior"""
    print("🔽 Downloader Simulator Started")
    print("=" * 50)
    
    # Simulate network request to download "payload"
    print("\n[1] Attempting to download payload...")
    try:
        # Safe URL - just fetches a benign page
        response = requests.get("https://httpbin.org/uuid", timeout=5)
        print(f"✅ Connected to remote server: httpbin.org")
        print(f"📦 Downloaded {len(response.content)} bytes")
    except Exception as e:
        print(f"⚠️  Network request failed: {e}")
    
    time.sleep(1)
    
    # Create multiple files in temp directory
    print("\n[2] Writing downloaded files to disk...")
    temp_dir = Path(tempfile.gettempdir()) / "sentinel_test"
    temp_dir.mkdir(exist_ok=True)
    
    files_created = []
    for i in range(5):
        file_path = temp_dir / f"payload_{i}.dat"
        file_path.write_text(f"Simulated payload {i}\nTimestamp: {datetime.now()}\n")
        files_created.append(file_path)
        print(f"📄 Created: {file_path.name}")
        time.sleep(0.2)
    
    print(f"\n✅ Simulation complete!")
    print(f"📁 Files created in: {temp_dir}")
    print(f"🧹 Cleanup: Delete {temp_dir} to remove test files")

if __name__ == "__main__":
    simulate_downloader()
