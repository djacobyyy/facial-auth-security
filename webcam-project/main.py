"""Launch the security monitor and facial-authentication GUI together."""
import subprocess
import sys
from pathlib import Path


BASE = Path(__file__).resolve().parent


def stop_process(process):
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def main():
    if len(sys.argv) > 2 or (len(sys.argv) == 2 and sys.argv[1] != "--simple"):
        print("Usage: python main.py [--simple]")
        return 2

    gui_script = "main_gui.py" if len(sys.argv) == 2 else "main_gui_account.py"
    monitor = None
    gui = None
    try:
        print("Starting facial authentication system...", flush=True)
        monitor = subprocess.Popen([sys.executable, str(BASE / "security_monitor.py")], cwd=BASE)
        print("Security monitor started.", flush=True)
        gui = subprocess.Popen([sys.executable, str(BASE / gui_script)], cwd=BASE)
        print("GUI started.", flush=True)
        gui.wait()
        print("GUI closed.", flush=True)
        return gui.returncode
    except KeyboardInterrupt:
        print("\nInterrupted; stopping GUI...", flush=True)
        stop_process(gui)
        return 130
    finally:
        if monitor is not None and monitor.poll() is None:
            print("Stopping security monitor...", flush=True)
            stop_process(monitor)
            print("Done.", flush=True)


if __name__ == "__main__":
    raise SystemExit(main())