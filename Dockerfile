# =============================================================================
# SentinelAI — Full Application Image
# Runs the host-side Python app that orchestrates sandbox containers.
# The sandbox itself (sentinelai-sandbox) must be built separately via
# Dockerfile.sandbox and made available as a Docker image at runtime.
# =============================================================================

FROM python:3.11-slim

LABEL maintainer="SentinelAI"
LABEL description="SentinelAI Malware Analysis Platform"
LABEL version="1.0"

# Prevent pyc files and buffer stdout/stderr
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/app

# Install Docker CLI (so the host app can launch sandbox containers)
# and essential system utilities
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    ca-certificates \
    gnupg \
    lsb-release \
    psmisc \
    procps \
    && install -m 0755 -d /etc/apt/keyrings \
    && curl -fsSL https://download.docker.com/linux/debian/gpg \
       | gpg --dearmor -o /etc/apt/keyrings/docker.gpg \
    && chmod a+r /etc/apt/keyrings/docker.gpg \
    && echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] \
       https://download.docker.com/linux/debian \
       $(lsb_release -cs) stable" \
       > /etc/apt/sources.list.d/docker.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends docker-ce-cli \
    && rm -rf /var/lib/apt/lists/*

# Create a non-root user for running the app
RUN groupadd --gid 1000 sentinel && \
    useradd --uid 1000 --gid sentinel --shell /bin/bash --create-home sentinel

WORKDIR /app

# Install Python dependencies first (layer caching)
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copy the full application source
COPY app/         ./app/
COPY demo.py      .
COPY batch_analyze.py .
COPY build_sandbox.py .
COPY forensic_scan.py .

# Copy data directory structure (samples + placeholder dirs)
COPY data/samples/ ./data/samples/

# Create output directories that the app writes to
RUN mkdir -p reports data/logs data/quarantine && \
    chown -R sentinel:sentinel /app

# Switch to non-root user
USER sentinel

# Mount points documentation:
#   -v /var/run/docker.sock:/var/run/docker.sock  (required — Docker-in-Docker access)
#   -v $(pwd)/reports:/app/reports                (persist HTML/JSON reports)
#   -v $(pwd)/data/logs:/app/data/logs            (persist behavior logs)
#   -e GEMINI_API_KEY=your_key                    (optional — LLM analysis)

# Default: show usage / available samples
CMD ["python3", "demo.py"]
