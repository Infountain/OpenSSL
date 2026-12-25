"""Host simulation of an update decision. Never loads or executes firmware."""
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
import hashlib
import struct


def openssl(*args, data=None, check=True):
    return run(["openssl", *args], input=data, capture_output=True, check=check)


def package(board, version, image):
    return struct.pack(">4sI", board, version) + hashlib.sha256(image).digest()


def decide(public, manifest, signature, image, minimum):
    if len(manifest) != 40:
        return "invalid format"
    result = openssl("dgst", "-sha256", "-verify", public, "-signature",
                     signature, data=manifest, check=False)
    if result.returncode:
        return "verification failed"
    board, version, digest = struct.unpack(">4sI32s", manifest)
    if board != b"ECU1":
        return "wrong board"
    if version < minimum:
        return "rollback"
    if hashlib.sha256(image).digest() != digest:
        return "image mismatch"
    return "eligible for trial"


def main():
    with TemporaryDirectory() as directory:
        private = Path(directory) / "private.pem"
        public = Path(directory) / "public.pem"
        signature = Path(directory) / "signature"
        openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                "-out", private)
        openssl("pkey", "-in", private, "-pubout", "-out", public)
        image = b"simulated fan controller"
        good = package(b"ECU1", 8, image)
        old = package(b"ECU1", 6, image)
        other = package(b"ECU2", 8, image)
        for name, signed, received, payload, expected in [
            ("release 8", good, good, image, "eligible for trial"),
            ("changed bytes", good, good, image + b"!", "image mismatch"),
            ("changed version", old, good, image, "verification failed"),
            ("another model", other, other, image, "wrong board"),
            ("release 6", old, old, image, "rollback"),
            ("short record", good, good[:-1], image, "invalid format"),
        ]:
            openssl("dgst", "-sha256", "-sign", private, "-out", signature, data=signed)
            actual = decide(public, received, signature, payload, minimum=7)
            print(f"{name:18} {actual}")
            if actual != expected:
                raise AssertionError((name, expected, actual))


if __name__ == "__main__":
    main()
