import frida

from config import HOOK_FILE
from collector import collector


class FridaManager:

    def __init__(self):

        self.device = frida.get_local_device()

        self.session = None
        self.script = None

        self.pid = None

    #####################################################

    def _on_message(self, message, data):

        print(message)

        if message["type"] != "send":
            return

        payload = message["payload"]

        # رسائل معلومات فقط
        if "api" not in payload:
            return
        collector.on_api(

            process_name=self.process_name,

            pid=payload["pid"],

            api=payload["api"]

        )

    #####################################################

    def start(self, executable, process_name):

        self.pid = self.device.spawn([executable])
        self.process_name = process_name

        self.session = self.device.attach(self.pid)

        with open(HOOK_FILE, "r", encoding="utf8") as f:

            source = f.read()

        self.script = self.session.create_script(source)

        self.script.on("message", self._on_message)

        self.script.load()
        print("[+] Hook Loaded")

        self.device.resume(self.pid)
        print(f"[+] PID = {self.pid}")
        return self.pid

    #####################################################

    def stop(self):

        try:

            if self.session:

                self.session.detach()

        except:

            pass