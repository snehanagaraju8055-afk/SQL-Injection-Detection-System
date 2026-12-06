from flask import Flask, render_template, request
import sqlite3
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# Capability code
CAPABILITY_CODE = os.environ.get("CAPABILITY_CODE", "CLOUD2026")

# Generate AES-256 key
if not os.path.exists("secret.key"):
    with open("secret.key", "wb") as file:
        file.write(os.urandom(32))

with open("secret.key", "rb") as file:
    AES_KEY = file.read()

if len(AES_KEY) != 32:
    raise ValueError("Invalid AES-256 key")


# AES-256 encryption
def encrypt_data(data):
    aes = AESGCM(AES_KEY)
    nonce = os.urandom(12)
    encrypted = aes.encrypt(nonce, data.encode(), None)
    return nonce + encrypted


# AES-256 decryption
def decrypt_data(encrypted_data):
    aes = AESGCM(AES_KEY)
    nonce = encrypted_data[:12]
    ciphertext = encrypted_data[12:]
    return aes.decrypt(nonce, ciphertext, None).decode()


# Create database
def create_database():
    conn = sqlite3.connect("users.db")

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            username TEXT UNIQUE,
            password TEXT
        )
    """)

    existing = conn.execute(
        "SELECT username FROM users LIMIT 1"
    ).fetchone()

    if existing is None:
        encrypted_username = encrypt_data("student").hex()
        hashed_password = generate_password_hash("demo123")

        conn.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            (encrypted_username, hashed_password)
        )

    conn.commit()
    conn.close()


# Home page
@app.route("/")
def home():
    return render_template("index.html", message="")


# Login page
@app.route("/login", methods=["POST"])
def login():

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    capability_code = request.form.get("capability_code", "")

    # Layer 1: Capability code verification
    if capability_code != CAPABILITY_CODE:
        return render_template(
            "index.html",
            message="Access denied! Invalid Capability Code."
        )

    # Input validation
    if not username or not password:
        return render_template(
            "index.html",
            message="Please enter username and password!"
        )

    # Input length validation
    if len(username) > 50 or len(password) > 100:
        return render_template(
            "index.html",
            message="Input length exceeded!"
        )

    # Basic suspicious input detection
    suspicious = ["--", ";", " OR ", " UNION "]

    if any(
        item in username.upper() or item in password.upper()
        for item in suspicious
    ):
        return render_template(
            "index.html",
            message="Suspicious input detected and blocked!"
        )

    # Layer 2: Database access
    conn = sqlite3.connect("users.db")

    try:
        cursor = conn.cursor()

        # Fixed SQL query: user input is not joined into SQL
        cursor.execute(
            "SELECT username, password FROM users"
        )

        users = cursor.fetchall()

    finally:
        conn.close()

    # Verify encrypted username and hashed password
    for stored_username, stored_password in users:

        decrypted_username = decrypt_data(
            bytes.fromhex(stored_username)
        )

        if (
            decrypted_username == username
            and check_password_hash(stored_password, password)
        ):
            return render_template(
                "index.html",
                message="Login successful!"
            )

    return render_template(
        "index.html",
        message="Invalid username or password!"
    )


# Run application
if __name__ == "__main__":
    create_database()
    app.run(debug=False)