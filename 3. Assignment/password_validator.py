import re
import math
import hashlib
import requests
from difflib import SequenceMatcher

# -----------------------------
# CONFIG
# -----------------------------
COMMON_PATTERNS = [
    "12345", "123456", "qwerty", "password", "admin",
    "letmein", "welcome", "iloveyou"
]

HIBP_API = "https://api.pwnedpasswords.com/range/"
HIBP_CACHE = set()   # acts like a simple bloom filter substitute

# -----------------------------
# UTILITY FUNCTIONS
# -----------------------------
def similarity(a, b):
    return int(SequenceMatcher(None, a.lower(), b.lower()).ratio() * 100)

def shannon_entropy(password):
    freq = {}
    for c in password:
        freq[c] = freq.get(c, 0) + 1

    entropy = 0
    for count in freq.values():
        p = count / len(password)
        entropy -= p * math.log2(p)

    return entropy * len(password)

def sha1_hash(password):
    return hashlib.sha1(password.encode()).hexdigest().upper()

# -----------------------------
# BREACH CHECK
# -----------------------------
def check_breach(password):
    sha1 = sha1_hash(password)
    prefix = sha1[:5]
    suffix = sha1[5:]

    # Cache check
    if sha1 in HIBP_CACHE:
        return True

    response = requests.get(HIBP_API + prefix)
    if response.status_code != 200:
        return False

    for line in response.text.splitlines():
        h, count = line.split(":")
        if h == suffix:
            HIBP_CACHE.add(sha1)
            return True

    return False

# -----------------------------
# POLICY VALIDATION
# -----------------------------
def validate_password(password, username=""):
    results = {}

    results["length"] = len(password) >= 12
    results["uppercase"] = len(re.findall(r"[A-Z]", password))
    results["lowercase"] = len(re.findall(r"[a-z]", password))
    results["numbers"] = len(re.findall(r"[0-9]", password))
    results["special"] = len(re.findall(r"[^\w]", password))

    results["pattern"] = None
    for p in COMMON_PATTERNS:
        if p in password.lower():
            results["pattern"] = p
            break

    results["similarity"] = similarity(password, username) if username else 0
    results["breached"] = check_breach(password)

    return results

# -----------------------------
# STRENGTH SCORING
# -----------------------------
def password_strength(password, validation):
    score = 0
    feedback = []

    entropy = shannon_entropy(password)
    score += min(40, entropy / 2)

    variety = sum([
        validation["uppercase"] > 0,
        validation["lowercase"] > 0,
        validation["numbers"] > 0,
        validation["special"] > 0
    ])
    score += variety * 10

    if validation["pattern"]:
        score -= 15
        feedback.append(f'Avoid keyboard patterns like "{validation["pattern"]}"')

    if validation["similarity"] > 50:
        score -= 15
        feedback.append("Make password less similar to personal information")

    if validation["breached"]:
        score = 0
        feedback.append("Password found in known data breaches")

    score = max(0, min(100, int(score)))

    if score < 80:
        feedback.append("Consider adding more random characters")

    crack_years = int(2 ** entropy / (10 ** 10 * 60 * 60 * 24 * 365))

    return {
        "entropy": int(entropy),
        "score": score,
        "crack_time": crack_years,
        "feedback": feedback
    }

# -----------------------------
# DEMO OUTPUT
# -----------------------------
def run_demo(password, username):
    print("=== PASSWORD VALIDATION ===")
    print("Enter new password: ***********\n")

    validation = validate_password(password, username)

    print("VALIDATION RESULTS:")
    print(f'✓ Length: {len(password)} characters (minimum 12)' if validation["length"] else "✗ Length too short")
    print(f'✓ Contains uppercase letters: {validation["uppercase"]}')
    print(f'✓ Contains lowercase letters: {validation["lowercase"]}')
    print(f'✓ Contains numbers: {validation["numbers"]}')
    print(f'✓ Contains special characters: {validation["special"]}')

    if validation["pattern"]:
        print(f'✗ Contains common pattern: "{validation["pattern"]}" detected')
    else:
        print("✓ No common patterns detected")

    if validation["similarity"] > 50:
        print(f'✗ Similar to username "{username}": {validation["similarity"]}% match')
    else:
        print("✓ Not similar to username")

    print("✗ Found in known data breaches" if validation["breached"] else "✓ Not in known data breaches")

    strength = password_strength(password, validation)

    print("\nSTRENGTH ANALYSIS:")
    print(f'Entropy: {strength["entropy"]} bits')
    print(f'Estimated crack time: {strength["crack_time"]} years')
    print(f'Strength score: {strength["score"]}/100')

    print("\nRECOMMENDATIONS:")
    for i, msg in enumerate(strength["feedback"], 1):
        print(f"{i}. {msg}")

    final = "Password acceptable but could be stronger" if strength["score"] >= 70 else "Password too weak"
    print(f"\nFINAL STATUS: {final}")

if __name__ == "__main__":
    password = input("Enter new password: ")
    username = input("Enter username: ")
    run_demo(password, username)
