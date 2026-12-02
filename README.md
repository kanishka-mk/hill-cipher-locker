# Hill Cipher Locker

Hill Cipher Locker is an educational Streamlit app for exploring matrix-based
encryption. Enter a key to encrypt and decrypt text or small images, and inspect
the transformations and pixel statistics. It is designed to work in a browser
on laptops and phones.

> **Do not use this app to protect real data.** The Hill cipher is a classroom
> demonstration, not modern encryption. Do not upload sensitive photos or
> messages.

## Features

- Generate a valid 2×2, 3×3, or 4×4 key, or enter one manually.
- Encrypt/decrypt text and view step-by-step matrix multiplication.
- Encrypt grayscale, RGB, or RGBA images, compare the round-trip, and download
  the encrypted PNG.
- Inspect image histograms and pixel correlation, or compare decryption using
  a different key.
- Image uploads are limited to 5 MB and supported formats (PNG, JPG/JPEG,
  WEBP, BMP). Images above the processing size are downscaled in memory.
- Responsive dark interface for mobile and desktop browsers.

## Live demo

[Open the live demo](https://your-app-name.streamlit.app) *(replace this
placeholder with the deployed app URL).*

## Requirements

- Python 3.11 (also suitable for local development with Python 3.10+)
- Dependencies pinned in `requirements.txt`

## Run locally

From the project directory:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
streamlit run app.py
```

Open the local URL printed by Streamlit, usually
`http://localhost:8501`.

Run the test suite with:

```powershell
python tests.py
```

## Deploy to Streamlit Community Cloud

1. Push this repository to GitHub.
2. Visit [share.streamlit.io](https://share.streamlit.io/) and sign in with
   GitHub.
3. Select **New app**, choose the `hill-cipher-locker` repository and `main`
   branch, and set the main file path to `app.py`.
4. Deploy. Streamlit Community Cloud provides an HTTPS URL ending in
   `.streamlit.app`; copy it into the Live demo link above if desired.

The app does not save uploaded files to disk. Streamlit keeps interactive
widget values, including the user-entered key matrix, in server-side session
memory while a session is active; this app does not write keys or uploads to
files or a database. Do not use this educational app with sensitive data.

## Limitations

The Hill cipher is weak against known-plaintext attacks: enough matching
plaintext and ciphertext blocks can reveal the key. It also provides no
authentication or integrity, and image transforms can preserve structure.
Trailing `X` padding in text is ambiguous if the original message itself ends
with `X`. Use modern authenticated encryption such as AES-GCM for real
applications.

## Project files

- `hill_cipher.py` — HillCipher class and matrix/image operations.
- `app.py` — Streamlit application entry point.
- `tests.py` — focused tests for keys, text, and image round-trips.
- `requirements.txt` — pinned direct runtime dependencies.
- `.streamlit/config.toml` — Streamlit server and dark-theme configuration.
