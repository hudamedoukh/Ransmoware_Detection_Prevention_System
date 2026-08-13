import time

from collector import active_processes
from saver import save_sequence
from config import TIMEOUT_SECONDS


def timeout_monitor():

    while True:

        now = time.time()

        for pid in list(active_processes.keys()):

            process = active_processes[pid]

            if now - process["start_time"] >= TIMEOUT_SECONDS:

                save_sequence(
                    process_name=process["process_name"],
                    sequence=process["sequence"],
                    completed=False
                )

                del active_processes[pid]

        time.sleep(1)