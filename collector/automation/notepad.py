import random
import time
import subprocess

from pywinauto.application import Application
from pywinauto.keyboard import send_keys

from collector import collector
from frida_manager import FridaManager


TEXTS = [
    "Machine learning is transforming cybersecurity research.",
    "This is a benign application used for dataset collection.",
    "Windows API monitoring helps detect ransomware behavior.",
    "Artificial intelligence can classify API call sequences.",
    "Collecting realistic user behavior improves model accuracy."
]


def random_text():

    text = ""

    for _ in range(random.randint(4, 8)):
        text += random.choice(TEXTS) + " "

    return text


def run():

    ####################################################
    # Start Notepad with Frida
    ####################################################

    manager = FridaManager()

    pid = manager.start(
    r"C:\Windows\System32\notepad.exe",
    "notepad.exe"
)

    ####################################################
    # Wait until window appears
    ####################################################

    app = None

    for _ in range(20):

        try:

            app = Application(backend="uia").connect(process=pid)

            break

        except:

            time.sleep(0.5)

    if app is None:

        manager.stop()

        raise RuntimeError("Cannot connect to Notepad")

    ####################################################
    # Get controls
    ####################################################

    window = app.top_window()

    window.wait("ready", timeout=10)

    edit = window.child_window(control_type="Edit")

    ####################################################
    # Simulate real user actions
    ####################################################

    edit.type_keys(random_text(), with_spaces=True)

    send_keys("{ENTER}")

    edit.type_keys(random_text(), with_spaces=True)

    time.sleep(0.5)

    send_keys("^a")

    time.sleep(0.3)

    send_keys("^c")

    time.sleep(0.3)

    send_keys("^v")

    time.sleep(0.3)

    send_keys("{LEFT}")

    send_keys("{RIGHT}")

    send_keys("{UP}")

    send_keys("{DOWN}")

    time.sleep(0.3)

    send_keys("^z")

    time.sleep(0.3)

    send_keys("^y")

    ####################################################
    # Wait until Collector finishes
    ####################################################

    print(">>> Waiting for collector...")

    collector.wait(pid)

    print(">>> Collector finished.")

    ####################################################
    # Stop Frida
    ####################################################

    manager.stop()

    collector.cleanup(pid)

    ####################################################
    # Kill Notepad
    ####################################################

    subprocess.run(
        ["taskkill", "/F", "/PID", str(pid)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL
    )