"""Launch the security monitor and facial-authentication GUI together."""
import subprocess
import sys
from pathlib import Path
from threading import Thread

from incident_responder import responder_running


BASE = Path(__file__).resolve().parent
MONITOR_READY = "Security monitor listening on UDP 127.0.0.1:5005"


def forward_output(stream):
    with stream:
        for line in stream:
            print(line, end="", flush=True)


def stop_process(process):
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def start_responder():
    """Start the incident responder; failure is non-fatal (returns None)."""
    if responder_running():
        return None
    try:
        process = subprocess.Popen(
            [sys.executable, "-u", str(BASE / "incident_responder.py")],
            cwd=BASE, stdout=subprocess.PIPE, text=True,
        )
    except OSError:
        print("Incident responder failed to start.", file=sys.stderr, flush=True)
        return None
    Thread(target=forward_output, args=(process.stdout,), daemon=True).start()
    return process


def main():
    if len(sys.argv) > 2 or (len(sys.argv) == 2 and sys.argv[1] != "--simple"):
        print("Usage: python main.py [--simple]")
        return 2

    gui_script = "main_gui.py" if len(sys.argv) == 2 else "main_gui_account.py"
    monitor = None
    responder = None
    gui = None
    try:
        print("Starting facial authentication system...", flush=True)
        monitor = subprocess.Popen(
            [sys.executable, "-u", str(BASE / "security_monitor.py")],
            cwd=BASE, stdout=subprocess.PIPE, text=True,
        )
        first_line = monitor.stdout.readline()
        if first_line.strip() != MONITOR_READY:
            monitor.stdout.close()
            print("Security monitor failed to start.", file=sys.stderr, flush=True)
            return 1
        print(first_line, end="", flush=True)
        Thread(target=forward_output, args=(monitor.stdout,), daemon=True).start()
        responder = start_responder()
        gui = subprocess.Popen([sys.executable, str(BASE / gui_script)], cwd=BASE)
        print("GUI started.", flush=True)
        while gui.poll() is None:
            if monitor.poll() is not None:
                print("Security monitor exited unexpectedly.", file=sys.stderr, flush=True)
                return 1
            try:
                gui.wait(timeout=0.25)
            except subprocess.TimeoutExpired:
                continue
        print("GUI closed.", flush=True)
        return gui.returncode
    except KeyboardInterrupt:
        print("\nInterrupted; stopping GUI...", flush=True)
        return 130
    finally:
        stop_process(gui)
        stop_process(responder)
        if monitor is not None and monitor.poll() is None:
            print("Stopping security monitor...", flush=True)
            stop_process(monitor)
            print("Done.", flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
