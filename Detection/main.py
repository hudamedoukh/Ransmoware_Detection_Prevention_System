import time
import psutil
from process_monitor import ProcessMonitor
from frida_monitor import FridaMonitor

WHITELIST = {
    "system",
    "registry",
    "idle",
    "svchost.exe",
    "csrss.exe",
    "services.exe",
    "lsass.exe",
    "smss.exe",
    "wininit.exe",
    "winlogon.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "conhost.exe",
    "cmd.exe",
    "powershell.exe",
    "explorer.exe",
    "runtimebroker.exe",
    "chrome.exe",
    "msedge.exe",
    "tasklist.exe",
    "python.exe",
    "frida-helper-x86.exe",
    "frida-helper-x86_64.exe",
    # Windows search / COM noise (often short-lived or refuse Frida)
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "searchindexer.exe",
    "searchhost.exe",
    "dllhost.exe",
    "sihost.exe",
    "taskhostw.exe",
    "backgroundtaskhost.exe",
    "applicationframehost.exe",
    "systemsettings.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "textinputhost.exe",
    "ctfmon.exe",
    "securityhealthservice.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "smartscreen.exe",
    "git.exe",
}

SKIP = {
    "mpcmdrun.exe",
    "sppsvc.exe",
    "wmiprvse.exe",
    "audiodg.exe",
}

WHITELIST_LOWER = {x.lower() for x in WHITELIST} | {x.lower() for x in SKIP}

print("Starting ProcessMonitor...")
monitor = ProcessMonitor()
print("Starting FridaMonitor...")
frida_monitor = FridaMonitor()
print("Initialization Done")
print("Watching for new processes (Ctrl+C to stop)...\n")

while True:
    try:
        new_processes = monitor.get_new_processes()

        for process in new_processes:
            try:
                proc = psutil.Process(process["pid"])
                process_creation_time = proc.create_time()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

            name = process["name"].lower()
            if name in WHITELIST_LOWER:
                continue

            print(f"[+] New process: {process['name']} (PID {process['pid']})")

            frida_monitor.attach(
                process["pid"],
                process["name"],
                process_creation_time
            )

        # Poll often so we attach before startup APIs finish
        time.sleep(0.2)

    except KeyboardInterrupt:
        print("\nStopped.")
        break
    except Exception as e:
        print(f"[-] Monitor loop error: {e}")
        time.sleep(1)
