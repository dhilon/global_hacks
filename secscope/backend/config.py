"""Central path + constant resolution for SecScope.

Everything resolves to absolute paths so the app works regardless of the CWD
the Flask process is launched from.
"""
import os

# secscope/backend/config.py -> secscope/ -> global_hacks/ -> Cyber/
BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
SECSCOPE_DIR = os.path.dirname(BACKEND_DIR)
GLOBAL_HACKS_DIR = os.path.dirname(SECSCOPE_DIR)
CYBER_DIR = os.path.dirname(GLOBAL_HACKS_DIR)


def _find_csci_dir():
    """Locate the CSCI 3403 toolkit. Env override wins; otherwise search a few
    likely spots so the app survives being moved around."""
    env = os.environ.get("CSCI_3403_DIR")
    if env and os.path.isdir(env):
        return env
    candidates = [
        os.path.join(CYBER_DIR, "CSCI_3403"),
        os.path.join(GLOBAL_HACKS_DIR, "CSCI_3403"),
        os.path.join(CYBER_DIR, "csci_3403"),
    ]
    for c in candidates:
        if os.path.isdir(c):
            return c
    return candidates[0]  # best guess; errors surface clearly downstream


# The CSCI 3403 toolkit. Allow override via env for portability.
CSCI_DIR = _find_csci_dir()

DATA_DIR = os.path.join(SECSCOPE_DIR, "data")
DB_PATH = os.path.join(DATA_DIR, "secscope.db")
LOG_PATH = os.path.join(DATA_DIR, "secscope.log")

# CSCI 3403 class assets used by the toolkit / labs.
PRIVATE_PEM = os.path.join(CSCI_DIR, "private.pem")
PUBLIC_PEM = os.path.join(CSCI_DIR, "public.pem")
COMMON_PASSWORDS = os.path.join(CSCI_DIR, "common_passwords.txt")
# Default username list for hydra -L (override with COMMON_USERNAMES env).
COMMON_USERNAMES = os.environ.get("COMMON_USERNAMES") or os.path.expanduser(
    "~/Downloads/top-usernames-shortlist.txt")
CAROL_RULE = os.path.join(CSCI_DIR, "carol.rule")
LOOT_LOG = os.path.join(CSCI_DIR, "loot.log")
PCAP = os.path.join(CSCI_DIR, "ssh_capture.pcap")
HYDRA_RESTORE = os.path.join(CSCI_DIR, "hydra.restore")
SAMPLE_HASHES = {
    "alice": os.path.join(CSCI_DIR, "alice.txt"),
    "bob": os.path.join(CSCI_DIR, "bob.txt"),
    "carol": os.path.join(CSCI_DIR, "carol.txt"),
}

COLLECTOR_SCRIPT = os.path.join(CSCI_DIR, "collector.py")

# Service port (matches the class script).
COLLECTOR_PORT = 8000
NGROK_API = "http://127.0.0.1:4040/api/tunnels"

# The venv python that runs long-lived child processes.
VENV_PYTHON = os.path.join(SECSCOPE_DIR, ".venv", "bin", "python")

# Vite dev origin (CORS).
FRONTEND_ORIGINS = ["http://localhost:5173", "http://127.0.0.1:5173"]

# launchd label prefix for always-on services.
LAUNCHD_PREFIX = "edu.csci3403"

os.makedirs(DATA_DIR, exist_ok=True)
