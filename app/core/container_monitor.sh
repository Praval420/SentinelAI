#!/bin/bash
# SentinelAI In-Container Behavioral Monitor
# Runs inside Docker, observes the malware process, writes log to shared mount

MALWARE_CMD="$1"           # e.g. "wine agentesla.exe"
SHARED_DIR="/home/Admin"   # Mounted from host's data/samples/
LOG_FILE="$SHARED_DIR/.sentinel_behavior_log.json"
DURATION="${2:-60}"        # Default 60 seconds observation

# Start monitoring log
cat > "$LOG_FILE" << 'EOF'
{"events": [
EOF

# Track counts
FILE_CREATES=0
FILE_MODIFIES=0
FILE_DELETES=0
NET_CONNECTIONS=0
PROCESSES=0
PERSIST_ATTEMPTS=0

# Start the malware in background
eval "$MALWARE_CMD" &
MALWARE_PID=$!

echo "  {\"type\": \"process_start\", \"pid\": $MALWARE_PID, \"cmd\": \"$(echo $MALWARE_CMD | tr '"' "'")\"}" >> "$LOG_FILE"

# Monitor for DURATION seconds
ELAPSED=0
POLL_INTERVAL=2

while [ $ELAPSED -lt $DURATION ]; do
    # Check if process still running
    if ! kill -0 $MALWARE_PID 2>/dev/null; then
        echo "  ,{\"type\": \"process_exit\", \"pid\": $MALWARE_PID}" >> "$LOG_FILE"
        break
    fi

    # Count files in shared dir that changed (crude but effective)
    CURRENT_FILES=$(ls -la "$SHARED_DIR" 2>/dev/null | wc -l)
    
    # Monitor network (should be 0 with --network none)
    NET=$(ss -tnp 2>/dev/null | grep "$MALWARE_PID" | wc -l)
    if [ "$NET" -gt "0" ]; then
        NET_CONNECTIONS=$((NET_CONNECTIONS + NET))
        echo "  ,{\"type\": \"network_connection\", \"count\": $NET}" >> "$LOG_FILE"
    fi

    # Monitor process spawning
    CHILD_PROCS=$(pgrep -P $MALWARE_PID 2>/dev/null | wc -l)
    if [ "$CHILD_PROCS" -gt "0" ]; then
        PROCESSES=$((PROCESSES + CHILD_PROCS))
        echo "  ,{\"type\": \"child_process\", \"count\": $CHILD_PROCS}" >> "$LOG_FILE"
    fi

    sleep $POLL_INTERVAL
    ELAPSED=$((ELAPSED + POLL_INTERVAL))
done

# Kill malware if still running
kill -9 $MALWARE_PID 2>/dev/null

# Write final stats
cat >> "$LOG_FILE" << EOF
  ,{"type": "summary",
    "network_connections": $NET_CONNECTIONS,
    "child_processes": $PROCESSES,
    "duration_observed": $ELAPSED
  }
]}
EOF
