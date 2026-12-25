"""Single sender and receiver, one simulated session, full HMAC tags."""
import hmac
import secrets
import struct


def receive(key, message, tag, last):
    if not hmac.compare_digest(hmac.digest(key, message, "sha256"), tag):
        return "authentication failed", last
    if len(message) != 7:
        return "invalid size", last
    stream, counter, duty = struct.unpack(">HIB", message)
    if stream != 12 or duty > 100:
        return "invalid command", last
    if counter <= last:
        return "stale", last
    return "accepted", counter


def main():
    key = secrets.token_bytes(32)
    last = 0
    for counter, duty, changed, expected, state in [
        (1, 40, False, "accepted", 1),
        (1, 40, False, "stale", 1),
        (9, 50, True, "authentication failed", 1),
        (3, 120, False, "invalid command", 1),
        (2, 55, False, "accepted", 2),
    ]:
        message = struct.pack(">HIB", 12, counter, duty)
        tag = hmac.digest(key, message, "sha256")
        if changed:
            message = message[:-1] + bytes([duty + 1])
        result, last = receive(key, message, tag, last)
        print(f"counter {counter}  {result:24} last accepted {last}")
        if (result, last) != (expected, state):
            raise AssertionError((result, last))


if __name__ == "__main__":
    main()
