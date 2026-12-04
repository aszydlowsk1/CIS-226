import hashlib
import hmac
import os
import tempfile

CHUNK_SIZE = 65536  # read files 64 KB at a time so large files do not fill memory

# Menu name -> (hashlib name, expected hex length, security note)
ALGORITHMS = {
    "MD5": ("md5", 32, "WEAK: collisions are practical. Use only for basic corruption checks."),
    "SHA-128": ("sha1", 40, "WEAK: collisions demonstrated (SHAttered, 2017). Legacy use only."),
    "SHA-256": ("sha256", 64, "STRONG: recommended for integrity checking."),
}

# Friendly aliases employees might type
ALIASES = {
    "MD5": "MD5",
    "SHA-128": "SHA-128",
    "SHA128": "SHA-128",
    "SHA-1": "SHA-128",
    "SHA1": "SHA-128",
    "SHA-256": "SHA-256",
    "SHA256": "SHA-256",
}

HEX_DIGITS = set("0123456789abcdef")


def normalize_algorithm(name):
    """Return the standard menu name for what the user typed, or None."""
    return ALIASES.get(name.strip().upper())


def clean_hash(value):
    """Trim spaces and lowercase so pasted hashes compare correctly."""
    return value.strip().lower()


def is_valid_hash(value, algorithm):
    """True only if the value is hex and the right length for the algorithm."""
    expected_length = ALGORITHMS[algorithm][1]
    return len(value) == expected_length and set(value) <= HEX_DIGITS


def hash_data(data, algorithm):
    """Hash a piece of text. Returns (ok, result_or_error_message)."""
    algorithm = normalize_algorithm(algorithm)
    if algorithm is None:
        return False, "Invalid hashing algorithm. Choose MD5, SHA-128, or SHA-256."
    hasher = hashlib.new(ALGORITHMS[algorithm][0])
    hasher.update(data.encode("utf-8"))
    return True, hasher.hexdigest()


def hash_file(filename, algorithm):
    """Hash a file in chunks. Returns (ok, result_or_error_message)."""
    algorithm = normalize_algorithm(algorithm)
    if algorithm is None:
        return False, "Invalid hashing algorithm. Choose MD5, SHA-128, or SHA-256."
    hasher = hashlib.new(ALGORITHMS[algorithm][0])
    try:
        with open(filename, "rb") as file:
            for chunk in iter(lambda: file.read(CHUNK_SIZE), b""):
                hasher.update(chunk)
    except FileNotFoundError:
        return False, "File not found."
    except IsADirectoryError:
        return False, "That path is a folder, not a file."
    except PermissionError:
        return False, "Permission denied."
    except OSError as error:
        return False, "Could not read file: " + str(error)
    return True, hasher.hexdigest()


def hash_file_all(filename):
    """Hash a file with all three algorithms in a single read."""
    hashers = {name: hashlib.new(info[0]) for name, info in ALGORITHMS.items()}
    try:
        with open(filename, "rb") as file:
            for chunk in iter(lambda: file.read(CHUNK_SIZE), b""):
                for hasher in hashers.values():
                    hasher.update(chunk)
    except FileNotFoundError:
        return False, "File not found."
    except IsADirectoryError:
        return False, "That path is a folder, not a file."
    except PermissionError:
        return False, "Permission denied."
    except OSError as error:
        return False, "Could not read file: " + str(error)
    return True, {name: h.hexdigest() for name, h in hashers.items()}


def detect_algorithm(hash_value):
    """Guess the algorithm from the hash length (32, 40, or 64 hex characters)."""
    for name, info in ALGORITHMS.items():
        if is_valid_hash(hash_value, name):
            return name
    return None


def verify_file(filename, trusted_hash, algorithm=None):
    """Compare a file's hash to the trusted hash from the download site.
    If algorithm is None it is detected from the length of the trusted hash.
    Returns (status, message) where status is VERIFIED, MODIFIED, or ERROR."""
    trusted_hash = clean_hash(trusted_hash)

    if algorithm is None:
        algorithm = detect_algorithm(trusted_hash)
        if algorithm is None:
            return "ERROR", "The trusted hash is not a valid MD5, SHA-1, or SHA-256 value."
    else:
        algorithm = normalize_algorithm(algorithm)
        if algorithm is None:
            return "ERROR", "Invalid hashing algorithm. Choose MD5, SHA-128, or SHA-256."
        if not is_valid_hash(trusted_hash, algorithm):
            return "ERROR", ("The trusted hash is the wrong length or has non-hex characters "
                             "for " + algorithm + ". Check that you picked the right algorithm.")

    ok, result = hash_file(filename, algorithm)
    if not ok:
        return "ERROR", result

    # hmac.compare_digest compares in constant time (good security habit)
    if hmac.compare_digest(result, trusted_hash):
        message = "VERIFIED: the file matches the trusted " + algorithm + " hash. It has not changed."
        if algorithm != "SHA-256":
            message += " Note: " + algorithm + " is weak against deliberate tampering; prefer SHA-256."
        return "VERIFIED", message
    return "MODIFIED", ("WARNING: hash mismatch. The file was changed or corrupted. "
                        "Do NOT open it. Download it again from the official source.")


def run_test_cases():
    """Five test cases that compare script output to known, published results."""
    results = []

    def record(name, passed):
        results.append(passed)
        print(name + " - " + ("PASS" if passed else "FAIL"))

    # Known reference values (also confirmed with md5sum, sha1sum, sha256sum)
    known = {
        "": {
            "MD5": "d41d8cd98f00b204e9800998ecf8427e",
            "SHA-128": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            "SHA-256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        },
        "Hello World": {
            "MD5": "b10a8db164e0754105b7a99be72e3fe5",
            "SHA-128": "0a4d55a8d778e5022fab701977c5d840bbc486d0",
            "SHA-256": "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e",
        },
    }

    # Test 1: empty string, all three algorithms
    record("Test 1: Empty string with MD5, SHA-128, SHA-256",
           all(hash_data("", a) == (True, h) for a, h in known[""].items()))

    # Test 2: "Hello World", all three algorithms
    record("Test 2: 'Hello World' with MD5, SHA-128, SHA-256",
           all(hash_data("Hello World", a) == (True, h) for a, h in known["Hello World"].items()))

    folder = tempfile.mkdtemp()
    good_file = os.path.join(folder, "download.bin")
    with open(good_file, "wb") as f:
        f.write(b"Hello World")

    # Test 3: unmodified file verifies with the correct trusted hash
    status, _ = verify_file(good_file, known["Hello World"]["SHA-256"], "SHA-256")
    status_auto, _ = verify_file(good_file, known["Hello World"]["MD5"])  # auto-detect
    record("Test 3: Unmodified file passes integrity check", status == "VERIFIED" and status_auto == "VERIFIED")

    # Test 4: a single changed character is detected
    bad_file = os.path.join(folder, "corrupted.bin")
    with open(bad_file, "wb") as f:
        f.write(b"Hello World!")  # one extra character
    status, _ = verify_file(bad_file, known["Hello World"]["SHA-256"], "SHA-256")
    record("Test 4: Modified file is detected", status == "MODIFIED")

    # Test 5: bad input is handled safely (missing file, wrong-length hash, bad algorithm)
    s1, _ = verify_file(os.path.join(folder, "nope.bin"), known["Hello World"]["SHA-256"], "SHA-256")
    s2, _ = verify_file(good_file, "abc123", "SHA-256")
    s3 = hash_data("x", "SHA-999")[0]
    record("Test 5: Missing file, bad hash, and bad algorithm handled",
           s1 == "ERROR" and s2 == "ERROR" and s3 is False)

    # Cleanup
    for path in (good_file, bad_file):
        if os.path.exists(path):
            os.remove(path)
    os.rmdir(folder)

    print("Result: " + str(sum(results)) + " of " + str(len(results)) + " tests passed.")
    return all(results)


def ask_algorithm():
    while True:
        choice = input("Choose MD5, SHA-128, or SHA-256: ")
        algorithm = normalize_algorithm(choice)
        if algorithm:
            return algorithm
        print("Invalid choice. Try again.")


def main():
    print("=== Hash Calculator / File Integrity Checker ===")
    print("A hash is a digital fingerprint. If even one bit of a file changes,")
    print("its hash changes completely. Compare your file's hash to the one the")
    print("official download site publishes to confirm the file is intact.")
    print("")
    print("1. Hash text")
    print("2. Hash a file (shows all three hashes)")
    print("3. Verify file integrity")
    print("4. Run test cases")
    print("5. Exit")

    while True:
        choice = input("\nSelect an option (1-5): ").strip()

        if choice == "1":
            text = input("Enter text to hash: ")
            algorithm = ask_algorithm()
            ok, result = hash_data(text, algorithm)
            print("Hash:" if ok else "Error:", result)
            if ok:
                print("Note:", ALGORITHMS[normalize_algorithm(algorithm)][2])

        elif choice == "2":
            filename = input("Enter file path: ").strip().strip('"')
            ok, result = hash_file_all(filename)
            if ok:
                for name, value in result.items():
                    print(name + ": " + value)
            else:
                print("Error:", result)

        elif choice == "3":
            filename = input("Enter downloaded file path: ").strip().strip('"')
            trusted = input("Paste the trusted hash from the official site: ")
            status, message = verify_file(filename, trusted)
            print(message)

        elif choice == "4":
            run_test_cases()

        elif choice == "5":
            print("Exiting program.")
            break

        else:
            print("Invalid choice. Please try again.")


if __name__ == "__main__":
    main()
