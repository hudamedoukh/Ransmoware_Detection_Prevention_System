import psutil
import time


class ProcessMonitor:

    def __init__(self):
        self.known_pids = set(psutil.pids())

    def get_new_processes(self):

        current = set(psutil.pids())

        new_pids = current - self.known_pids

        self.known_pids = current

        processes = []

        for pid in new_pids:
            try:
                p = psutil.Process(pid)

                processes.append({
                    "pid": pid,
                    "name": p.name(),
                    "exe": p.exe()
                })

            except Exception:
                continue

        return processes