"""Hash Cracker (dictionary demo) module.

Educational demonstration of WHY weak passwords are dangerous: given a hash
of a weak password, a small wordlist, and fast unsalted hashing, the password
falls instantly. The lesson is defensive — use long, unique passwords and
slow, salted hashing (bcrypt/argon2) for real systems.

This only tries a provided wordlist against a single hash you supply. It is
meant for your own test hashes in a classroom setting.
"""

import hashlib

SUPPORTED = ("md5", "sha1", "sha256")


def _hash(word, algo):
    return hashlib.new(algo, word.encode("utf-8")).hexdigest()


def crack(target_hash, wordlist, algo="md5"):
    """Try each word in the wordlist against the target hash.

    `wordlist` is an iterable of candidate passwords (e.g. lines from a file).
    Returns the cracked password or a not-found result.
    """
    algo = algo.lower()
    if algo not in SUPPORTED:
        return {"error": f"Unsupported algorithm. Use one of: {', '.join(SUPPORTED)}"}

    target = (target_hash or "").strip().lower()
    if not target:
        return {"error": "No target hash provided."}

    tried = 0
    for word in wordlist:
        word = word.strip()
        if not word:
            continue
        tried += 1
        if _hash(word, algo) == target:
            return {
                "cracked": True,
                "password": word,
                "tried": tried,
                "algo": algo,
                "explanation": (
                    f"Cracked after {tried} guess(es). A weak password hashed with "
                    f"fast unsalted {algo.upper()} is trivial to reverse with a wordlist. "
                    "Use long, unique passwords and slow salted hashing (bcrypt/argon2)."
                ),
            }

    return {
        "cracked": False,
        "tried": tried,
        "algo": algo,
        "explanation": (
            f"Not found after {tried} guess(es). The password wasn't in this wordlist — "
            "which is exactly the goal: strong, unpredictable passwords resist dictionary attacks."
        ),
    }


if __name__ == "__main__":
    import json
    # Demo: md5("password123") cracked from a tiny inline wordlist.
    demo_hash = hashlib.md5(b"password123").hexdigest()
    print(json.dumps(crack(demo_hash, ["123456", "letmein", "password123"], "md5"), indent=2))
