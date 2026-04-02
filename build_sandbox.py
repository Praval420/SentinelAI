import subprocess
import sys
import os

def build_sandbox():
    """Build the SentinelAI sandbox Docker image"""
    print("🐳 SentinelAI Sandbox Builder")
    print("=" * 30)
    
    # Check if Docker is installed
    try:
        subprocess.run(["docker", "--version"], check=True, capture_output=True)
    except (subprocess.CalledProcessError, FileNotFoundError):
        print("❌ Error: Docker is not installed or not in your PATH.")
        print("Please install Docker Desktop from https://www.docker.com/products/docker-desktop")
        return False

    image_name = "sentinelai-sandbox"
    dockerfile = "Dockerfile.sandbox"

    if not os.path.exists(dockerfile):
        print(f"❌ Error: {dockerfile} not found in current directory.")
        return False

    print(f"🔨 Building Docker image: {image_name}...")
    try:
        # Build the image
        result = subprocess.run(
            ["docker", "build", "-t", image_name, "-f", dockerfile, "."],
            check=True
        )
        print("\n✅ Success! Sandbox image is ready.")
        print("\nTo enable Docker isolation, set the environment variable:")
        print("   export SENTINELAI_USE_DOCKER=true")
        print("Or update app/core/config.py: USE_DOCKER_ISOLATION = True")
        return True
    except subprocess.CalledProcessError as e:
        print(f"\n❌ Build failed: {e}")
        return False

if __name__ == "__main__":
    if build_sandbox():
        sys.exit(0)
    else:
        sys.exit(1)
