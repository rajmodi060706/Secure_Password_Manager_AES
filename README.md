# Secure Password Manager with AES Encryption (Student Minor Project)

A local Flask + SQLite web application for learning secure credential storage. It uses **Fernet authenticated encryption** (AES-based encryption plus integrity protection) and derives an encryption key from the master password using PBKDF2-HMAC-SHA256.

## Features
- First-run master password setup (minimum 12 characters)
- Master password verification and lock/unlock
- Add, view, search, update and delete saved credentials
- AES-based encryption of website, username, password and notes in SQLite
- Random 20-character password generator
- PDF export of a **safe inventory only** (website + username; never passwords)
- Student project report and user manual PDFs included in `docs/`

## Requirements
- Windows 10/11, Python 3.10+ recommended
- Internet only for the one-time installation of Python packages

## Run on your PC (Windows)
1. Install Python from https://www.python.org/downloads/ and tick **Add Python to PATH**.
2. Extract this ZIP to a folder, e.g. `C:\Projects\secure_password_manager_aes`.
3. Open that folder in VS Code, or open Command Prompt in the folder.
4. Create a virtual environment:
   ```bat
   py -m venv .venv
   .venv\Scripts\activate
   ```
5. Install dependencies:
   ```bat
   python -m pip install --upgrade pip
   pip install -r requirements.txt
   ```
6. Start the app:
   ```bat
   python app.py
   ```
7. Open http://127.0.0.1:5000 in your browser.
8. Create a strong master password and start adding test credentials.

## Important files
- `app.py` — Flask routes, encryption, database operations
- `vault.db` — created automatically on first run; contains encrypted credential fields
- `vault.salt` — generated salt for key derivation; keep it with the database backup
- `templates/` — HTML pages
- `static/style.css` — styling
- `docs/` — student project report and user manual PDFs

## Safety notes
- This is an educational local project, not a professionally audited password manager.
- Do not use it to store real or high-value passwords. Test with sample credentials.
- The master password cannot be recovered. If forgotten, the vault cannot be decrypted.
- Back up `vault.db` and `vault.salt` together; losing either can make your data unusable.
- The app listens only on `127.0.0.1` (your own PC), not your local network.
- The encryption key is held in server memory while unlocked and is cleared when you lock the vault or stop the app.
- Use a unique master password and keep your PC account protected.
