import os
import sys

os.environ.setdefault("HPC_NO_AUTOAPP", "1")
os.environ.setdefault("SERVICE_TOKEN", "test-token")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "services"))
