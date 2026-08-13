import threading

from timeout_monitor import timeout_monitor

threading.Thread(
    target=timeout_monitor,
    daemon=True
).start()

print("Timeout Monitor Started")