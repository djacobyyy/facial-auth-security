"""Demo attacker for the presentation: try to fool the security monitor.

  --mode forge            unsigned fake "Len authenticated" event
  --mode bad-signature    same event with a made-up hmac
  --mode replay --file F  resend raw packet bytes saved from Wireshark
  --mode replay --capture build a validly signed event with the real key (this
                          stands in for a packet sniffed from the wire), send it,
                          then send the identical bytes again

forge and bad-signature never touch the key file.
"""
import argparse
import json
import secrets
import socket
import time
from datetime import datetime

ADDRESS = ("127.0.0.1", 5005)


def fake_event():
    return {
        "event": "recognition_attempt",
        "timestamp": datetime.now().astimezone().isoformat(),
        "mode": "authentication",
        "requested_user": "Len",
        "identity": "Len",
        "result": "recognized",
        "recognition_pass": True,
        "liveness": "live",
    }


def send(sock, data, label):
    sock.sendto(data, ADDRESS)
    print(f"Sent {label} ({len(data)} bytes) to {ADDRESS[0]}:{ADDRESS[1]} from port {sock.getsockname()[1]}:")
    print("  " + data.decode("utf-8", errors="replace"))


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--mode", required=True, choices=["forge", "bad-signature", "replay"])
    parser.add_argument("--file", help="raw packet saved from Wireshark (replay mode)")
    parser.add_argument("--capture", action="store_true",
                        help="replay mode: sign a real event with the key, send it twice")
    args = parser.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        if args.mode == "forge":
            send(sock, json.dumps(fake_event()).encode("utf-8"), "UNSIGNED forged event")
        elif args.mode == "bad-signature":
            event = fake_event()
            event.update(nonce=secrets.token_hex(16), sent_at=time.time(),
                         hmac=secrets.token_hex(32))   # random, not a real MAC
            send(sock, json.dumps(event).encode("utf-8"), "event with MADE-UP hmac")
        elif args.file:
            with open(args.file, "rb") as handle:
                send(sock, handle.read(), f"replayed packet from {args.file}")
        elif args.capture:
            from event_signing import sign_event   # only replay --capture reads the key
            packet = sign_event(fake_event())
            send(sock, packet, "valid signed event (first time)")
            time.sleep(0.5)
            send(sock, packet, "IDENTICAL bytes again (replay)")
        else:
            parser.error("replay mode needs --file PATH or --capture")
    finally:
        sock.close()


if __name__ == "__main__":
    main()
