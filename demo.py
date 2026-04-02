#!/usr/bin/env python3
"""
SentinelAI Sandbox Demo
Quick demonstration of sandbox capabilities
"""

import sys
import json
import webbrowser
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent))

import os
import logging
from app.core.runtime_observer import RuntimeObserver


def main():
    """Run sandbox demo"""
    os.system('clear' if os.name == 'posix' else 'cls')
    
    # Suppress all warning and info logs to keep terminal clean
    logging.getLogger().setLevel(logging.ERROR)
    for logger_name in logging.root.manager.loggerDict:
        logging.getLogger(logger_name).setLevel(logging.ERROR)
        
    print("""
╔══════════════════════════════════════════════════════════════╗
║                    SentinelAI Sandbox Demo                   ║
║                  Mode 2: Observed Deep Scan                  ║
╚══════════════════════════════════════════════════════════════╝
    """)
    
    if len(sys.argv) < 2:
        print("Usage: python demo.py <file_path>")
        print("\nAvailable test samples:")
        samples_dir = Path(__file__).parent / "data" / "samples"
        if samples_dir.exists():
            for sample in samples_dir.glob("*.py"):
                print(f"  - {sample.name}")
        print("\nExample:")
        print("  python demo.py data/samples/benign_script.py")
        print("  python demo.py data/samples/downloader_sim.py")
        sys.exit(1)
    
    file_path = sys.argv[1]
    
    # Create observer with 60 second timeout for "Deep Scan"
    observer = RuntimeObserver(timeout=60)
    
    # Run observation
    report = observer.observe(file_path)
    
    print("\n✅ Demo complete! Check the reports/ directory for detailed JSON output.")


if __name__ == "__main__":
    main()
