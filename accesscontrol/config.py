"""Machine-local preferences and local SQL credentials."""
import json
import os
import sys
import socket
from tempfile import NamedTemporaryFile
from pathlib import Path

APP_DIR = Path(os.getenv("LOCALAPPDATA", str(Path.home() / ".local/share"))) / "FaceAccessControl"


def local_ipv4():
    """Return the LAN address used by this machine for outbound traffic."""
    sock=None
    try:
        sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        # Connecting a UDP socket sends nothing; it only selects the outgoing interface.
        sock.connect(('10.255.255.255',1))
        address=sock.getsockname()[0]
        if address and not address.startswith('127.'):
            return address
    except OSError:
        pass
    finally:
        if sock: sock.close()
    try:
        for item in socket.getaddrinfo(socket.gethostname(),None,socket.AF_INET):
            address=item[4][0]
            if not address.startswith('127.'):
                return address
    except OSError:
        pass
    return None
DEFAULT_DOORBELL_SOUND = "sounds/doorbell.wav"
SIMULATION_KEYS = {'simulate_db_failure','simulate_sd_failure','simulate_sd_full','simulate_controller_offline'}
NEUTRAL_TEMPLATE_LIMIT = 3
SMILE_TEMPLATE_LIMIT = 2
# Operational settings used until an administrator saves a revision in SQL. Face thresholds
# are decision points (0-100, see face_score.py), not probabilities.
DEFAULT_SETTINGS = {
    "antispoof_threshold": 0.8,
    "face_grant_threshold": 80.0,
    "face_pin_threshold": 60.0,
    "face_camera_check_threshold": 50.0,
    "pin_failure_limit": 3,
    "pin_timeout_seconds": 60.0,
    "pin_failure_window_seconds": 60,
    "pin_block_seconds": 60,
    "battery_monitor_threshold": 50,
    "battery_critical_threshold": 20,
    "camera_failure_timeout_seconds": 3.0,
    "scan_timeout_seconds": 10.0,
    "message_display_seconds": 8.0,
    "access_history_retention_years": 5,
}
# Permission codes assigned to roles. The codes are stored in SQL: do not rename them.
PERMISSIONS = {
    "zones.manage": "Create custom access zones",
    "users.zones": "Assign user zones", "controllers.zones": "Assign controller zones",
    "users.view": "View people", "users.create": "Add people",
    "users.edit": "Edit people and enroll faces", "users.delete": "Delete people",
    "pins.change": "Change PIN", "pins.test": "Test PIN",
    "history.view": "View entry history", "diagnostics.view": "View all diagnostics",
    "service.mode": "Use service diagnostics and camera preview",
    "reception.control": "Use office reception preview and simulated door release",
    "security.alerts": "View and acknowledge security alerts",
    "roles.manage": "Manage roles and permission conflicts",
    "operators.manage": "Manage operator accounts", "settings.manage": "Manage configuration",
}

def effective_settings(saved):
    """Complete saved settings with defaults added in newer versions."""
    saved=dict(saved)
    if 'pin_block_seconds' not in saved and saved.get('pin_failure_window_seconds')==300:
        saved['pin_failure_window_seconds']=60
    return {**DEFAULT_SETTINGS,**saved}


def resource_path(relative):
    """Locate a bundled resource, both from source and in a PyInstaller build."""
    return Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent)) / relative

def model_directory():
    """Return the 'models' folder next to the executable or the source tree."""
    # Never use cwd (shortcut Start in) or saved absolute model paths.
    base = Path(sys.executable).resolve().parent if getattr(sys, 'frozen', False) else Path(__file__).resolve().parent.parent
    return base / 'models'


def load_config():
    """Read config.json, dropping obsolete keys and session-only simulations."""
    path = APP_DIR / "config.json"
    if not path.exists():
        return {"doorbell_sound_path": DEFAULT_DOORBELL_SOUND}
    config = json.loads(path.read_text(encoding="utf-8"))
    config.pop('detector_path', None)
    config.pop('recognizer_path', None)
    config.pop('audible_sound_path', None)
    # Failure simulations are session-only. Discard values written by older
    # versions so a previous test cannot poison the next real startup.
    for key in SIMULATION_KEYS:
        config.pop(key,None)
    if not config.get("doorbell_sound_path"):
        config["doorbell_sound_path"] = DEFAULT_DOORBELL_SOUND
    return config

def camera_profile(config, identifier):
    """Return the saved capture settings for a camera, or an empty dict."""
    profiles = config.get('camera_profiles', {})
    if identifier in profiles:
        return profiles[identifier]
    return next((d.get('capture', {}) for d in config.get('cameras', [])
                 if d['identifier'] == identifier), {})


def save_config(config):
    """Write config.json atomically, without obsolete keys and simulations."""
    config = {k:v for k,v in config.items() if k not in ('detector_path','recognizer_path','audible_sound_path') and k not in SIMULATION_KEYS}
    APP_DIR.mkdir(parents=True, exist_ok=True)
    path = APP_DIR / "config.json"
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(config, indent=2), encoding="utf-8")
    temporary.replace(path)

def secret_key(config):
    """Key under which the password for this server, database and login is stored."""
    return f"{config.get('server', '')}/{config.get('database', '')}/{config.get('username', '')}"

def load_password(config):
    """Return the saved SQL password, or '' for Windows authentication or none saved.

    The local sql-credentials.json file is checked first, then the OS credential vault.
    """
    if config.get("integrated", True):
        return ""
    path=APP_DIR / "sql-credentials.json"
    if path.exists():
        entries = json.loads(path.read_text(encoding="utf-8"))
        if secret_key(config) in entries:
            return entries[secret_key(config)]
    import keyring
    return keyring.get_password("FaceAccessControl", secret_key(config)) or ""

def store_password(config, password):
    """Save the SQL password in sql-credentials.json.

    The file is written atomically but the password in it is NOT encrypted; protection
    relies on access rights to the user's profile folder.
    """
    APP_DIR.mkdir(parents=True,exist_ok=True)
    path=APP_DIR / "sql-credentials.json"
    entries=json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    entries[secret_key(config)]=password
    file = NamedTemporaryFile(mode="w", encoding="utf-8", dir=APP_DIR, delete=False)
    temporary = Path(file.name)
    try:
        with file:
            json.dump(entries, file)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)

def store_password_in_vault(config, password):
    """Save the SQL password in the OS credential vault (Windows Credential Manager)."""
    import keyring
    keyring.set_password("FaceAccessControl", secret_key(config), password)
