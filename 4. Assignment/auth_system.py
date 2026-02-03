import os
import hashlib
import hmac
import sqlite3
from datetime import datetime, timedelta

DB_FILE = "users.db"


def get_db_connection():
    return sqlite3.connect(DB_FILE)


def create_table():
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        salt BLOB,
        password_hash BLOB,
        iterations INTEGER DEFAULT 100000,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        failed_attempts INTEGER DEFAULT 0,
        locked_until TIMESTAMP
    )
    """)

    conn.commit()
    conn.close()


# ================= REGISTRATION =================

def register_user(username, password):
    print("=== USER REGISTRATION ===")
    print(f"Username: {username}")
    print("Password: **********")

    salt = os.urandom(32)
    print(f"Generating salt: {salt.hex()[:16]}...")

    iterations = 100000
    print(f"Applying PBKDF2-HMAC-SHA256 ({iterations} iterations)...")

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt,
        iterations,
        dklen=32
    )

    print(f"Password hash: {password_hash.hex()[:16]}...")
    print("Storing in database...")

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO users (username, salt, password_hash, iterations)
        VALUES (?, ?, ?, ?)
    """, (username, salt, password_hash, iterations))

    conn.commit()
    conn.close()

    print("REGISTRATION SUCCESSFUL:")
    print("Salt stored: [32 bytes]")
    print("Hash stored: [32 bytes]")
    print(f"Iterations: {iterations}")


# ================= AUTHENTICATION =================

def authenticate(username, password):
    print("=== USER LOGIN ===")
    print(f"Username: {username}")
    print("Password: **********")

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT salt, password_hash, iterations, failed_attempts, locked_until
        FROM users WHERE username=?
    """, (username,))
    user = cursor.fetchone()

    if not user:
        print("User not found.")
        return False

    salt, stored_hash, iterations, failed_attempts, locked_until = user

    if locked_until:
        locked_until = datetime.fromisoformat(locked_until)
        if datetime.now() < locked_until:
            print("Account is locked. Try later.")
            return False

    print("Retrieving salt and hash...")
    print("Recomputing hash...")

    computed_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt,
        iterations,
        dklen=32
    )

    if hmac.compare_digest(computed_hash, stored_hash):
        print("Hash comparison: ✓ Match")
        print("Login successful!")

        cursor.execute("""
            UPDATE users SET failed_attempts=0, locked_until=NULL
            WHERE username=?
        """, (username,))
        conn.commit()
        conn.close()
        return True

    else:
        failed_attempts += 1
        print("Hash comparison: ✗ No match")

        lock_until = None
        if failed_attempts >= 5:
            delay = 2 ** failed_attempts
            lock_until = (datetime.now() + timedelta(seconds=delay)).isoformat()
            print(f"Account locked for {delay} seconds")

        cursor.execute("""
            UPDATE users
            SET failed_attempts=?, locked_until=?
            WHERE username=?
        """, (failed_attempts, lock_until, username))

        conn.commit()
        conn.close()

        print(f"Failed attempts: {failed_attempts}/5")
        print(f"Warning: {max(0, 5 - failed_attempts)} attempts remaining")
        return False


# ================= MAIN =================

if __name__ == "__main__":
    create_table()

    register_user("UjjawalSinha", "strongsecuredpassword")
    print()
    authenticate("UjjawalSinha", "strongsecuredpassword")
    print()
    authenticate("UjjawalSinha", "wrongpassword")
