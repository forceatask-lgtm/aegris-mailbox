import os
import sys
import traceback

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

try:
    from app import app as application
except Exception:
    with open(os.path.join(BASE_DIR, "stderr.log"), "a", encoding="utf-8") as f:
        f.write("\n--- Startup Error ---\n")
        traceback.print_exc(file=f)
    raise
