import frida
import subprocess
import time


def on_message(message, data):

    print(message)


# شغل Notepad
process = subprocess.Popen(
    r"C:\Windows\System32\notepad.exe"
)

time.sleep(1)

device = frida.get_local_device()

session = device.attach(process.pid)

with open("hook.js", encoding="utf8") as f:

    script = session.create_script(f.read())

script.on("message", on_message)

script.load()

print("[+] Hook Loaded")

input("Press Enter to exit...")