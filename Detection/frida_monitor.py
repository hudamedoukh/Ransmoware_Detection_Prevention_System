import frida
import time
import threading
import queue
import os
from datetime import datetime
from inference import predict
from api_modules import API_MODULES
from colorama import init, Fore, Style

init(autoreset=True)

from preprocessing import preprocess_sequence

# Collect up to 1000 raw API calls, then preprocess → 100 unique consecutive.
TIMEOUT_SECONDS = 20
RAW_LIMIT = 1000
# Max seconds for a single frida.attach + script.load attempt
ATTACH_ATTEMPT_SECONDS = 15

JS_TEMPLATE = r"""
const LIMIT = 1000;

let sequence = [];
let finished = false;

let installed = 0;
let failed = 0;

function flush(reason)
{
    if (finished)
        return;

    finished = true;

    send({
        type: "sequence",
        reason: reason,
        count: sequence.length,
        sequence: sequence
    });

    Interceptor.detachAll();
}

function armFlushRecv()
{
    recv("flush", function(message) {
        flush("timeout");
        armFlushRecv();
    });
}

armFlushRecv();

function hook(moduleName, apiName)
{
    try
    {
        const module = Process.getModuleByName(moduleName);
        const address = module.getExportByName(apiName);

        Interceptor.attach(address, {
            onEnter(args)
            {
                if (finished)
                    return;

                sequence.push(apiName);

                if (sequence.length % 250 === 0)
                {
                    send({
                        type: "progress",
                        count: sequence.length,
                        sequence: sequence.slice()
                    });
                }

                if (sequence.length >= LIMIT)
                    flush("limit");
            }
        });

        installed++;
    }
    catch(e)
    {
        failed++;
    }
}

//HOOKS//

send({
    type: "hook_status",
    installed: installed,
    failed: failed
});
"""


class FridaMonitor:

    def __init__(self):
        self.sessions = {}
        self.lock = threading.Lock()
        self.result_lock = threading.Lock()
        self.attach_queue = queue.Queue()

        os.makedirs("logs", exist_ok=True)

        hooks = []
        for dll, apis in API_MODULES.items():
            for api in apis:
                hooks.append(f'hook("{dll}", "{api}");')

        self.js_code = JS_TEMPLATE.replace("//HOOKS//", "\n".join(hooks))

        threading.Thread(
            target=self._attach_queue_worker,
            daemon=True,
            name="frida-attach-queue",
        ).start()

    def attach(self, pid, process_name, process_creation_time):
        """Queue attach — every PID will eventually get a DETECTION RESULT."""
        with self.lock:
            if pid in self.sessions:
                return
            self.sessions[pid] = {
                "session": None,
                "script": None,
                "process_name": process_name,
                "queued_at": time.time(),
                "start_time": None,
                "process_creation_time": process_creation_time,
                "finished": False,
                "finalized": False,
                "partial_sequence": [],
                "attaching": True,
            }

        self.attach_queue.put((pid, process_name, process_creation_time))
        threading.Thread(
            target=self.timeout_worker,
            args=(pid,),
            daemon=True,
        ).start()
        print(f"[*] Queued attach: {process_name} (PID {pid})")

    def _attach_queue_worker(self):
        while True:
            pid, process_name, process_creation_time = self.attach_queue.get()
            try:
                with self.lock:
                    info = self.sessions.get(pid)
                    if info is None or info.get("finished"):
                        continue
                self._attach_one(pid, process_name, process_creation_time)
            except Exception as e:
                self._finalize(
                    pid, process_name, [], f"attach-queue-error:{e}"
                )
            finally:
                self.attach_queue.task_done()

    def _attach_one(self, pid, process_name, process_creation_time):
        try:
            import psutil
            if not psutil.pid_exists(pid):
                self._finalize(pid, process_name, [], "exited-before-attach")
                return
        except Exception:
            pass

        print(f"[*] Attaching now: {process_name} (PID {pid})...")

        result = {"session": None, "script": None, "error": None}

        def do_attach():
            try:
                session = frida.attach(pid)
                script = session.create_script(self.js_code)
                script.on(
                    "message",
                    lambda message, data: self.on_message(
                        pid, process_name, script, message, data
                    ),
                )
                session.on(
                    "detached",
                    lambda reason, crash: self._on_detached(
                        pid, process_name, reason
                    ),
                )
                script.load()
                result["session"] = session
                result["script"] = script
            except Exception as e:
                result["error"] = e
                if result["session"] is not None:
                    try:
                        result["session"].detach()
                    except Exception:
                        pass

        t = threading.Thread(target=do_attach, daemon=True)
        t.start()
        t.join(timeout=ATTACH_ATTEMPT_SECONDS)

        if t.is_alive():
            # Attach/load hung — cannot safely kill frida thread; mark failed
            self._finalize(
                pid,
                process_name,
                [],
                f"attach-hung-after-{ATTACH_ATTEMPT_SECONDS}s",
            )
            return

        if result["error"] is not None:
            self._finalize(
                pid, process_name, [], f"attach-failed:{result['error']}"
            )
            return

        session = result["session"]
        script = result["script"]

        with self.lock:
            info = self.sessions.get(pid)
            if info is None or info.get("finished"):
                try:
                    session.detach()
                except Exception:
                    pass
                return
            info["session"] = session
            info["script"] = script
            info["start_time"] = time.time()
            info["attaching"] = False

        print(f"[+] Attached to PID {pid} ({process_name}) — collecting...")

    def _on_detached(self, pid, process_name, reason):
        with self.lock:
            info = self.sessions.get(pid)
            if info is None or info.get("finished"):
                return
            sequence = list(info.get("partial_sequence") or [])
            info["finished"] = True

        self._finalize(
            pid, process_name, sequence, f"detached:{reason}"
        )

    def timeout_worker(self, pid):
        while True:
            with self.lock:
                info = self.sessions.get(pid)
                if info is None or info["finished"]:
                    return

                attaching = info.get("attaching", False)
                start_time = info.get("start_time")
                script = info.get("script")
                process_name = info["process_name"]
                partial = list(info.get("partial_sequence") or [])

            # Still waiting in queue or mid-attach — collection clock not started.
            # Attach attempt itself has its own join timeout; just wait here.
            if attaching or start_time is None:
                time.sleep(0.2)
                continue

            if time.time() - start_time >= TIMEOUT_SECONDS:
                try:
                    if script is not None:
                        script.post({"type": "flush"})
                except Exception:
                    pass

                for _ in range(20):
                    time.sleep(0.25)
                    with self.lock:
                        info = self.sessions.get(pid)
                        if info is None or info["finished"]:
                            return

                with self.lock:
                    info = self.sessions.get(pid)
                    if info is None or info["finished"]:
                        return
                    sequence = list(info.get("partial_sequence") or [])
                    process_name = info["process_name"]
                    info["finished"] = True

                self._finalize(pid, process_name, sequence, "timeout")
                return

            time.sleep(0.5)

    def on_message(self, pid, process_name, script, message, data):
        try:
            self._handle_message(pid, process_name, message)
        except Exception as e:
            print(f"[-] Error handling message from PID {pid}: {e}")
            with self.lock:
                info = self.sessions.get(pid)
                sequence = list((info or {}).get("partial_sequence") or [])
            self._finalize(pid, process_name, sequence, f"handler-error:{e}")

    def _handle_message(self, pid, process_name, message):
        if message["type"] != "send":
            if message["type"] == "error":
                print(f"[-] Frida error PID {pid}: {message.get('stack', message)}")
            return

        payload = message["payload"]
        if not isinstance(payload, dict):
            print(payload)
            return

        msg_type = payload.get("type")

        if msg_type == "hook_status":
            print(
                f"[*] PID {pid} ({process_name}): "
                f"hooks installed={payload['installed']}, "
                f"failed={payload['failed']} — "
                f"collecting up to {RAW_LIMIT} raw API calls "
                f"(then -> 100 unique consecutive)..."
            )
            return

        if msg_type == "progress":
            seq = payload.get("sequence") or []
            with self.lock:
                if pid in self.sessions and not self.sessions[pid]["finished"]:
                    self.sessions[pid]["partial_sequence"] = list(seq)
            print(
                f"[*] PID {pid} ({process_name}): "
                f"{payload['count']}/{RAW_LIMIT} raw API calls"
            )
            return

        if msg_type != "sequence":
            return

        self._finalize(pid, process_name, payload["sequence"], payload["reason"])

    def _explain_reason(self, reason, raw_count):
        """Human-readable explanation of why monitoring ended this way."""
        r = str(reason)

        if r == "limit":
            return (
                "Collection succeeded",
                f"Collected {RAW_LIMIT} raw API calls, then converted to 100 unique consecutive calls.",
            )

        if r == "timeout":
            if raw_count == 0:
                return (
                    "Timed out with no APIs",
                    f"Attach succeeded, but no API calls were captured within {TIMEOUT_SECONDS}s "
                    "(process was idle or hooks did not cover its activity).",
                )
            return (
                "Timed out (partial collection)",
                f"Captured {raw_count}/{RAW_LIMIT} raw API calls within {TIMEOUT_SECONDS}s, "
                "then converted available calls to 100 unique consecutive.",
            )

        if r == "exited-before-attach":
            return (
                "Process exited before attach",
                "The PID disappeared before Frida could attach (short-lived process).",
            )

        if r.startswith("attach-failed:"):
            detail = r.split(":", 1)[-1].strip()
            return (
                "Attach failed",
                f"Frida could not attach to the process. Technical detail: {detail}",
            )

        if r.startswith("attach-hung"):
            return (
                "Attach hung",
                f"frida.attach / hook loading took longer than {ATTACH_ATTEMPT_SECONDS}s and was aborted.",
            )

        if r.startswith("attach-queue-error:"):
            detail = r.split(":", 1)[-1].strip()
            return (
                "Attach queue error",
                f"Error while preparing monitoring: {detail}",
            )

        if r.startswith("detached:"):
            detail = r.split(":", 1)[-1].strip()
            if raw_count == 0:
                return (
                    "Process exited after attach with no APIs",
                    f"Attach succeeded, then the process ended ({detail}) before any API calls were collected.",
                )
            return (
                "Process exited during collection",
                f"Collected {raw_count} API calls, then the process ended ({detail}) before reaching {RAW_LIMIT}.",
            )

        if r.startswith("handler-error:"):
            detail = r.split(":", 1)[-1].strip()
            return (
                "Handler error",
                f"An error occurred while processing data: {detail}",
            )

        return (
            "Unclassified reason",
            f"Reason code: {r}",
        )

    def _finalize(self, pid, process_name, sequence, reason):
        """Always print REAL-TIME DETECTION RESULT for this PID (once)."""
        with self.lock:
            info = self.sessions.get(pid)
            if info is not None and info.get("finalized"):
                return
            if info is not None:
                info["finished"] = True
                info["finalized"] = True
                start_time = (
                    info.get("start_time")
                    or info.get("queued_at")
                    or time.time()
                )
                process_creation_time = info["process_creation_time"]
                session = info.get("session")
            else:
                return

        sequence = list(sequence or [])
        raw_count = len(sequence)
        processed_sequence = preprocess_sequence(sequence)

        consecutive_unique = []
        previous = None
        for api in sequence:
            if api != previous:
                consecutive_unique.append(api)
                previous = api
        consecutive_unique_count = min(len(consecutive_unique), 100)
        unique_api_count = len(set(sequence)) if sequence else 0

        end_to_end_time = time.time() - start_time
        detection_time = time.time() - process_creation_time

        label, confidence, inference_time = predict(processed_sequence)
        prediction_color = Fore.RED if label == "Ransomware" else Fore.GREEN

        # status_title, status_detail = self._explain_reason(reason, raw_count)
        # insufficient = raw_count == 0
        # status_color = Fore.YELLOW if insufficient else Fore.CYAN

        with self.result_lock:
            print("\n" + "=" * 60)
            print("           REAL-TIME DETECTION RESULT")
            print("=" * 60)
            print(f"Process Name      : {process_name}")
            print(f"PID               : {pid}")
            print()
            print(f"Prediction        : {prediction_color}{label}{Style.RESET_ALL}")
            print(f"Confidence        : {confidence * 100:.2f}%")
            print()
            # print(f"Status            : {status_color}{status_title}{Style.RESET_ALL}")
            # print(f"Explanation       : {status_detail}")
            # if insufficient:
            #     print(
            #         f"Warning           : {Fore.YELLOW}No API calls collected — "
            #         f"model result is based on an empty/padded sequence and is unreliable{Style.RESET_ALL}"
            #     )
            # print()
            # print(f"Raw API Calls                  : {raw_count}")
            # print(f"Unique consecutive (for model) : {consecutive_unique_count}")
            # print(f"Distinct API Names             : {unique_api_count}")
            # print()
            print(f"Inference Time    : {inference_time:.2f} ms")
            print(f"Detection Time    : {detection_time:.3f} s")
            print(f"End-to-End Time   : {end_to_end_time:.3f} s")
            # print()
            # print(f"Reason code       : {reason}")
            print("=" * 60)

            with self.lock:
                pending = [
                    f"{v['process_name']}({k})"
                    for k, v in self.sessions.items()
                    if k != pid and not v.get("finished")
                ]
                queued = self.attach_queue.qsize()
            if pending:
                print(f"[*] Still collecting: {', '.join(pending)}")
            if queued:
                print(f"[*] Waiting in attach queue: {queued}")
            print("[*] Still watching for new processes...\n")

            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = os.path.join(
                "logs", f"{process_name}_{pid}_{timestamp}.txt"
            )
            with open(filename, "w", encoding="utf-8") as f:
                f.write(f"Process : {process_name}\n")
                f.write(f"PID     : {pid}\n")
                # f.write(f"Reason code : {reason}\n")
                # f.write(f"Status : {status_title}\n")
                # f.write(f"Explanation : {status_detail}\n")
                # f.write(f"Raw count : {raw_count}\n")
                # f.write(f"Unique consecutive : {consecutive_unique_count}\n")
                f.write(f"Prediction : {label}\n")
                f.write(f"Confidence : {confidence * 100:.2f}%\n")
                f.write(f"Inference Time : {inference_time:.2f} ms\n")
                f.write(f"Time to Detection : {detection_time:.2f} s\n\n")
                f.write("Unique APIs\n")
                f.write("-" * 40 + "\n")
                for api in sorted(set(sequence)):
                    f.write(api + "\n")
                f.write("\nSequence (raw)\n")
                f.write("-" * 40 + "\n")
                for api in sequence:
                    f.write(api + "\n")

        if session is not None:
            try:
                session.detach()
            except Exception:
                pass

        with self.lock:
            self.sessions.pop(pid, None)
