import csv
import json
import threading
from datetime import datetime

from config import OUTPUT_DIR, INDEX_FILE, LABEL

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

_lock = threading.Lock()


class DatasetSaver:

    def __init__(self):

        self.sample_counter = self._discover_last_sample()

    ##########################################################

    def _discover_last_sample(self):

        files = list(OUTPUT_DIR.glob("*.json"))

        if not files:
            return 0

        ids = []

        for f in files:

            try:
                ids.append(int(f.stem))

            except:
                pass

        return max(ids) if ids else 0

    ##########################################################

    def save(

        self,

        process_name,

        sequence,

        completed,

        duration

    ):

        with _lock:

            self.sample_counter += 1

            sample_id = self.sample_counter

            json_name = OUTPUT_DIR / f"{sample_id:06d}.json"

            data = {

                "sample_id": sample_id,

                "label": LABEL,

                "process_name": process_name,

                "sequence_length": len(sequence),

                "completed": completed,

                "duration": round(duration, 3),

                "timestamp": datetime.now().isoformat(),

                "sequence": sequence

            }

            with open(

                json_name,

                "w",

                encoding="utf8"

            ) as f:

                json.dump(

                    data,

                    f,

                    indent=4,

                    ensure_ascii=False

                )

            self._update_index(

                sample_id,

                process_name,

                len(sequence),

                completed,

                duration

            )

            print(

                f"[+] Saved Sample {sample_id:06d}"

            )

    ##########################################################

    def _update_index(

        self,

        sample_id,

        process_name,

        length,

        completed,

        duration

    ):

        write_header = not INDEX_FILE.exists()

        with open(

            INDEX_FILE,

            "a",

            newline="",

            encoding="utf8"

        ) as f:

            writer = csv.writer(f)

            if write_header:

                writer.writerow([

                    "sample_id",

                    "process_name",

                    "length",

                    "completed",

                    "duration"

                ])

            writer.writerow([

                sample_id,

                process_name,

                length,

                completed,

                round(duration,3)

            ])


dataset_saver = DatasetSaver()