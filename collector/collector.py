import time
import threading

from config import (
    SEQUENCE_LENGTH,
    TIMEOUT_SECONDS
)

from saver import dataset_saver


class Collector:

    def __init__(self):

        self.processes = {}

        self.lock = threading.Lock()

        self.monitor = threading.Thread(
            target=self._timeout_monitor,
            daemon=True
        )

        self.monitor.start()

    ###########################################################

    def on_api(self, process_name, pid, api):

        print(f"{pid} -> {api}")

        with self.lock:
            ...

        with self.lock:

            if pid not in self.processes:

                self.processes[pid] = {

                    "process_name": process_name,

                    "sequence": [],

                    "start_time": time.time(),

                    "completed": False,

                    "finished": False,

                    "event": threading.Event()

                }

            process = self.processes[pid]

            if process["finished"]:
                return

            sequence = process["sequence"]

            ##########################################
            # Remove consecutive duplicates
            ##########################################

            if len(sequence) == 0:

                sequence.append(api)

            elif sequence[-1] != api:

                sequence.append(api)

            ##########################################

            if len(sequence) >= SEQUENCE_LENGTH:

                process["completed"] = True

                self._finish(pid)


    ###########################################################

    def _finish(self, pid):

        process = self.processes[pid]

        if process["finished"]:
            return

        process["finished"] = True

        duration = time.time() - process["start_time"]
        dataset_saver.save(

            process_name=process["process_name"],

            sequence=process["sequence"],

            completed=process["completed"],

            duration=duration

        )

        process["event"].set()
    ###########################################################

    def wait(self, pid):

        if pid not in self.processes:
            return

        self.processes[pid]["event"].wait()

    ###########################################################

    def cleanup(self, pid):

        with self.lock:

            if pid in self.processes:

                del self.processes[pid]
    ###########################################################

    def is_finished(self, pid):

        if pid not in self.processes:

            return True

        return self.processes[pid]["finished"]
    ###########################################################

    def _timeout_monitor(self):

        while True:

            with self.lock:

                now = time.time()

                for pid in list(self.processes.keys()):

                    process = self.processes[pid]

                    if process["finished"]:
                        continue

                    elapsed = now - process["start_time"]

                    if elapsed >= TIMEOUT_SECONDS:

                        self._finish(pid)

            time.sleep(0.5)


collector = Collector()                