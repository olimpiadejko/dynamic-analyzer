import os
from pathlib import Path

VBOXMANAGE = Path(
    os.getenv("VBOXMANAGE_PATH", r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe")
)
VM_NAME = os.getenv("SANDBOX_VM_NAME", "MiniSandbox-Windows")
SNAPSHOT_NAME = os.getenv("SANDBOX_SNAPSHOT_NAME", "CzystyStan_Sysmon")

GUEST_USER = os.getenv("SANDBOX_GUEST_USER", "SandboxUser")
GUEST_PASS = os.getenv("SANDBOX_GUEST_PASS", "DAO2026!")
GUEST_TEMP_DIR = os.getenv("SANDBOX_GUEST_TEMP_DIR", r"C:\Temp")
GUEST_SYSMON_SCRIPT = os.getenv(
    "SANDBOX_SYSMON_SCRIPT", r"C:\SandboxTools\Export-Sysmon.ps1"
)
GUEST_SYSMON_JSON = os.getenv(
    "SANDBOX_SYSMON_JSON", r"C:\SandboxTools\sysmon_events.json"
)

VM_START_TIMEOUT = int(os.getenv("VM_START_TIMEOUT", "180"))
VM_SHUTDOWN_TIMEOUT = int(os.getenv("VM_SHUTDOWN_TIMEOUT", "180"))
VM_STATE_TIMEOUT = int(os.getenv("VM_STATE_TIMEOUT", "120"))
VBOX_COMMAND_TIMEOUT = int(os.getenv("VBOX_COMMAND_TIMEOUT", "60"))
GUEST_ADDITIONS_TIMEOUT = int(os.getenv("GUEST_ADDITIONS_TIMEOUT", "120"))
