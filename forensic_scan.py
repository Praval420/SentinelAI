import os
import subprocess
import time
from pathlib import Path
import json

# Configuration
SAMPLES_DIR = "data/samples"
REPORTS_DIR = "reports"
# Only include the actual malicious samples for the deep forensic test
SAMPLES_TO_RUN = [
    "Lockbit.exe",
    "agentesla.exe",
    "mal.exe",
    "malware.exe",
    "virus.exe",
    "ransomware_sim.py",
    "downloader_sim.py",
    "persistence_sim.py"
]

def run_analysis(sample_name):
    sample_path = os.path.join(SAMPLES_DIR, sample_name)
    print(f"\n" + "="*80)
    print(f"🔬 STARTING FORENSIC SCAN: {sample_name}")
    print(f"⏱️  Max analysis time: 180 seconds")
    print("="*80)
    
    start_time = time.time()
    try:
        # Run demo.py for each sample
        cmd = ["python3", "demo.py", sample_path]
        # We don't capture_output here so the user can see real-time log activity 
        # from the Wine/Docker container as it happens.
        result = subprocess.run(cmd, timeout=210) 
        
        duration = time.time() - start_time
        print(f"\n📊 FINISHED: {sample_name} in {duration:.2f}s")
        
    except subprocess.TimeoutExpired:
        print(f"\n⏰ TIMEOUT: {sample_name} analysis period ended.")
    except Exception as e:
        print(f"\n❌ ERROR: {sample_name} failed: {e}")

def main():
    print("🚀 SentinelAI Batch Analysis Engine initialized.")
    print(f"📂 Scanning directory: {SAMPLES_DIR}")
    print(f"📊 Found {len(SAMPLES_TO_RUN)} target samples for deep behavioral signature matching.")
    
    for i, sample in enumerate(SAMPLES_TO_RUN, 1):
        print(f"\n[Progress: {i}/{len(SAMPLES_TO_RUN)}]")
        run_analysis(sample)
        # Small cooldown between containers
        time.sleep(3)

    print("\n" + "#"*80)
    print("✅ FORENSIC BATCH SCAN COMPLETED")
    print(f"📁 All reports are stored in: {os.path.abspath(REPORTS_DIR)}")
    print("#"*80)

if __name__ == "__main__":
    main()
