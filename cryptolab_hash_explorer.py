"""Hash function explorer: digests, avalanche effect, salted password hashing.

Uses hashlib from the standard library. Educational demonstration.
"""
import hashlib
import hmac
import os
import time

ALGORITHMS = ["md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_256", "blake2b"]


def digest(text: str, algorithm: str = "sha256") -> str:
    return hashlib.new(algorithm, text.encode()).hexdigest()


def avalanche(text_a: str, text_b: str, algorithm: str = "sha256") -> tuple[int, int]:
    """Count differing bits between two digests (the avalanche effect)."""
    a = hashlib.new(algorithm, text_a.encode()).digest()
    b = hashlib.new(algorithm, text_b.encode()).digest()
    differing = sum(bin(x ^ y).count('1') for x, y in zip(a, b))
    return differing, len(a) * 8


def hash_password(password: str, salt: bytes | None = None,
                  iterations: int = 100_000) -> tuple[bytes, bytes]:
    salt = salt or os.urandom(16)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return salt, derived


def verify_password(password: str, salt: bytes, expected: bytes,
                    iterations: int = 100_000) -> bool:
    _, derived = hash_password(password, salt, iterations)
    return hmac.compare_digest(derived, expected)


def benchmark(algorithm: str, rounds: int = 20_000) -> float:
    start = time.perf_counter()
    for i in range(rounds):
        hashlib.new(algorithm, f"message-{i}".encode()).digest()
    return rounds / (time.perf_counter() - start)


def demo() -> None:
    text = "Shabd Vyas"
    print("=== Hash Function Explorer ===")
    print(f"Input: {text!r}\n")
    for algo in ALGORITHMS:
        d = digest(text, algo)
        print(f"  {algo:9s} ({len(d) * 4:3d} bits) {d[:48]}...")

    diff, total = avalanche("hello world", "hello worle")
    print(f"\nAvalanche: 'hello world' vs 'hello worle' (1 char changed)")
    print(f"  {diff}/{total} digest bits differ ({diff / total:.1%}) -- ideally ~50%")

    salt, stored = hash_password("correct horse battery staple")
    print(f"\nPBKDF2-HMAC-SHA256 (100k iterations), salt={salt.hex()[:16]}...")
    print(f"  correct password verifies: {verify_password('correct horse battery staple', salt, stored)}")
    print(f"  wrong password verifies  : {verify_password('Tr0ub4dor&3', salt, stored)}")
    assert verify_password("correct horse battery staple", salt, stored)
    assert not verify_password("Tr0ub4dor&3", salt, stored)

    print("\nThroughput (small messages, hashes/sec):")
    for algo in ["md5", "sha256", "sha512"]:
        print(f"  {algo:7s} {benchmark(algo):>10,.0f}/sec")
    print("Note: fast hashes suit integrity checks; passwords need slow KDFs like PBKDF2.")


if __name__ == "__main__":
    demo()
