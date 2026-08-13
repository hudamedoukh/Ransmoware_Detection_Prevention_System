from pathlib import Path

# ==============================
# Dataset
# ==============================

LABEL = "benign"

OUTPUT_DIR = Path("dataset") / LABEL

INDEX_FILE = Path("dataset") / "index.csv"

# ==============================
# Collection
# ==============================

SEQUENCE_LENGTH = 100

TIMEOUT_SECONDS = 20

REMOVE_CONSECUTIVE_DUPLICATES = True

# ==============================
# Hook
# ==============================

HOOK_FILE = "hook.js"

# ==============================
# Automation
# ==============================

WINDOW_WAIT_TIMEOUT = 10

SAMPLE_DELAY = 1