from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from encryption import encrypt_note, decrypt_note, derive_key, select_cipher
import time, json, os

app = Flask(__name__)
app.secret_key = "replace_this_with_a_random_secret_key"
DATA_FILE = "entries.json"
DEMO_PASSWORD = "admin123"

def load_entries():
    if not os.path.exists(DATA_FILE):
        return []
    try:
        with open(DATA_FILE, "r") as f:
            return json.load(f)
    except:
        return []

def save_entries(entries):
    with open(DATA_FILE, "w") as f:
        json.dump(entries, f, indent=2)

def require_auth():
    return session.get("auth") is True

@app.route("/")
def index():
    if not require_auth():
        return redirect(url_for("login"))
    return redirect(url_for("encrypt_page"))

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        pwd = request.form.get("password")
        if pwd == DEMO_PASSWORD:
            session["auth"] = True
            return redirect(url_for("encrypt_page"))
        return render_template("login.html", error="Invalid password")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/encrypt", methods=["GET","POST"])
def encrypt_page():
    if not require_auth(): return redirect(url_for("login"))
    if request.method == "POST":
        note = request.form.get("note","")
        if note:
            timestamp = str(int(time.time()))
            note_id = timestamp
            key = "my_secure_key"
            cipher = select_cipher(note_id)
            k = derive_key(key, cipher)
            ciphertext = encrypt_note(note, k, cipher)
            entry = {"note_id": note_id, "cipher": cipher, "ciphertext": ciphertext}
            entries = load_entries()
            entries.insert(0, entry)
            save_entries(entries)
            return render_template("encrypt.html", ciphertext=ciphertext, cipher=cipher, note_id=note_id)
    return render_template("encrypt.html")

@app.route("/decrypt", methods=["GET","POST"])
def decrypt_page():
    if not require_auth(): return redirect(url_for("login"))
    result = None
    if request.method == "POST":
        note_id = request.form.get("note_id","")
        ciphertext = request.form.get("ciphertext","")
        if note_id and ciphertext:
            key = "my_secure_key"
            cipher = select_cipher(note_id)
            k = derive_key(key, cipher)
            try:
                plaintext = decrypt_note(ciphertext, k, cipher)
                result = {"plaintext": plaintext, "cipher": cipher}
            except:
                result = {"error": "Decryption failed"}
    return render_template("decrypt.html", result=result)

@app.route("/history")
def history_page():
    if not require_auth(): return redirect(url_for("login"))
    entries = load_entries()
    return render_template("history.html", entries=entries)

if __name__ == "__main__":
    app.run(debug=True)
