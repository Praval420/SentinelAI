"""
Safe simulated persistence mechanism for testing sandbox detection
Simulates persistence attempts without actually modifying system
"""

import time
import platform
from pathlib import Path
import tempfile
from datetime import datetime

def simulate_persistence():
    """Simulate persistence mechanism attempts"""
    print("🔄 Persistence Simulator Started")
    print("=" * 50)
    print("⚠️  SAFE MODE: No actual system modifications")
    print()
    
    is_windows = platform.system() == "Windows"
    
    # Simulate copying to startup folder
    print("[1] Simulating startup folder persistence...")
    if is_windows:
        startup_path = Path.home() / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
        print(f"📁 Target: {startup_path}")
        print("⚠️  SIMULATION: Would copy executable to startup folder")
    else:
        print("ℹ️  Not Windows - skipping startup folder simulation")
    
    time.sleep(1)
    
    # Simulate registry modification (Windows only)
    print("\n[2] Simulating registry Run key modification...")
    if is_windows:
        print("📝 Target: HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run")
        print("⚠️  SIMULATION: Would add registry entry for autostart")
        
        # Actually create a test file to show "activity"
        test_file = Path(tempfile.gettempdir()) / "sentinel_persistence_test.txt"
        test_file.write_text(f"Persistence simulation log\nTimestamp: {datetime.now()}\n")
        print(f"📄 Created test log: {test_file}")
    else:
        print("ℹ️  Not Windows - skipping registry simulation")
    
    time.sleep(1)
    
    # Simulate scheduled task creation
    print("\n[3] Simulating scheduled task creation...")
    if is_windows:
        print("⏰ Task Name: SentinelTestTask")
        print("⚠️  SIMULATION: Would create scheduled task via schtasks")
    else:
        print("⏰ Cron Job Simulation")
        print("⚠️  SIMULATION: Would add cron job for persistence")
    
    time.sleep(1)
    
    # Simulate service installation
    print("\n[4] Simulating service installation...")
    if is_windows:
        print("🔧 Service Name: SentinelTestService")
        print("⚠️  SIMULATION: Would install Windows service")
    else:
        print("🔧 Systemd Service Simulation")
        print("⚠️  SIMULATION: Would create systemd service")
    
    print(f"\n✅ Simulation complete!")
    print("ℹ️  No actual system modifications were made")

if __name__ == "__main__":
    simulate_persistence()
