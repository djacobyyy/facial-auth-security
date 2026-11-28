import json
import socket
import time
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path


BASE = Path(__file__).resolve().parent
LOGS = BASE / "logs"
EVENTS_FILE = LOGS / "authentication_events.jsonl"
SUSPICIOUS_FILE = LOGS / "suspicious_events.jsonl"
STATISTICS_FILE = LOGS / "auth_statistics.json"
UDP_ADDRESS = ("127.0.0.1", 5005)
WINDOW_SECONDS = 30
FAILURE_LIMIT = 3


def new_counts():
    return {
        "total_attempts": 0,
        "successful_attempts": 0,
        "failed_attempts": 0,
    }


def new_statistics():
    return {"overall": new_counts(), "users": {}}


def update_statistics(statistics, event):
    result = event.get("result")
    if result not in ("recognized", "unknown"):
        return

    counters = [statistics["overall"]]
    user = event.get("logged_by")
    if isinstance(user, str) and user.strip():
        if user not in statistics["users"]:
            statistics["users"][user] = new_counts()
        counters.append(statistics["users"][user])

    for counts in counters:
        counts["total_attempts"] += 1
        if result == "recognized":
            counts["successful_attempts"] += 1
        else:
            counts["failed_attempts"] += 1


def load_statistics():
    statistics = new_statistics()
    if not EVENTS_FILE.exists():
        return statistics

    with EVENTS_FILE.open("r", encoding="utf-8") as events_file:
        for line in events_file:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(event, dict) and event.get("event") == "recognition_attempt":
                update_statistics(statistics, event)
    return statistics


def counts_with_rates(counts):
    total = counts["total_attempts"]
    success_rate = counts["successful_attempts"] / total if total else 0
    failure_rate = counts["failed_attempts"] / total if total else 0
    return {
        **counts,
        "success_rate": round(success_rate, 4),
        "failure_rate": round(failure_rate, 4),
    }


def write_statistics(statistics):
    report = {
        "overall": counts_with_rates(statistics["overall"]),
        "users": {
            user: counts_with_rates(counts)
            for user, counts in statistics["users"].items()
        },
    }
    with STATISTICS_FILE.open("w", encoding="utf-8") as statistics_file:
        json.dump(report, statistics_file, indent=2)
        statistics_file.write("\n")


def append_json_line(path, event):
    with path.open("a", encoding="utf-8") as output_file:
        output_file.write(json.dumps(event, separators=(",", ":"), ensure_ascii=False))
        output_file.write("\n")


def record_unknown(event, failures):
    user = event.get("logged_by")
    if event.get("result") != "unknown" or not isinstance(user, str) or not user.strip():
        return

    now = time.monotonic()
    user_failures = failures[user]
    while user_failures and now - user_failures[0] > WINDOW_SECONDS:
        user_failures.popleft()
    user_failures.append(now)

    if len(user_failures) >= FAILURE_LIMIT:
        alert = {
            "timestamp": datetime.now().astimezone().isoformat(),
            "event": "suspicious_authentication_activity",
            "user": user,
            "rule": "repeated_failed_authentication",
            "failure_count": FAILURE_LIMIT,
            "window_seconds": WINDOW_SECONDS,
        }
        append_json_line(SUSPICIOUS_FILE, alert)
        print(f"Suspicious activity detected for {user}: 3 failed attempts within 30 seconds")
        user_failures.clear()


def process_packet(packet, statistics, failures):
    try:
        event = json.loads(packet.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return

    if not isinstance(event, dict) or event.get("event") != "recognition_attempt":
        return

    append_json_line(EVENTS_FILE, event)
    update_statistics(statistics, event)
    write_statistics(statistics)

    result = event.get("result")
    if result == "recognized":
        identity = event.get("identity")
        name = identity if isinstance(identity, str) and identity else "Unknown"
        print(f"Face detected: {name}")
    elif result == "unknown":
        print("Face detected: Unknown")

    record_unknown(event, failures)


def main():
    LOGS.mkdir(parents=True, exist_ok=True)
    EVENTS_FILE.touch(exist_ok=True)
    SUSPICIOUS_FILE.touch(exist_ok=True)

    statistics = load_statistics()
    write_statistics(statistics)
    failures = defaultdict(deque)

    udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        udp_socket.bind(UDP_ADDRESS)
        print("Security monitor listening on UDP 127.0.0.1:5005")
        while True:
            packet, _address = udp_socket.recvfrom(65535)
            process_packet(packet, statistics, failures)
    except KeyboardInterrupt:
        pass
    finally:
        udp_socket.close()


if __name__ == "__main__":
    main()