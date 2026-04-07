import os
import subprocess
import time
from pathlib import Path
import json

SAMPLES_DIR = "data/samples"
REPORTS_DIR = "reports"
SAMPLES_TO_RUN = [
    "Lockbit.exe",
    "agentesla.exe",
    "mal.exe",
    "malware.exe",
    "virus.exe",
    "ransomware_sim.py",
    "downloader_sim.py",
    "persistence_sim.py",
    "eicar_test.com"]


def run_analysis(sample_name):
    sample_path = os.path.join(SAMPLES_DIR, sample_name)
    print(f"\n🚀 ANALYZING: {sample_name}...")
    
    start_time = time.time()
    try:
        # Run demo.py for each sample
        cmd = ["python3", "demo.py", sample_path]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=210) # 180s + grace
        
        duration = time.time() - start_time
        print(f"✅ FINISHED: {sample_name} in {duration:.2f}s")
        
    except subprocess.TimeoutExpired:
        print(f"⏰ TIMEOUT: {sample_name} took too long.")
    except Exception as e:
        print(f"❌ ERROR: {sample_name} failed: {e}")

def main():
    print("="*60)
    print("SENTINELAI FORRENSIC BATCH SCAN")
    print("="*60)
    
    for sample in SAMPLES_TO_RUN:
        run_analysis(sample)
        # Small sleep between runs to let Docker cleanup
        time.sleep(2)

if __name__ == "__main__":
    main()
