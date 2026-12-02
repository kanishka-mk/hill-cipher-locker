"""Streamlit interface for the educational Hill Cipher Locker."""

from __future__ import annotations

from io import BytesIO
import math
import warnings

import matplotlib.pyplot as plt
import numpy as np
import streamlit as st
from PIL import Image, ImageFile, UnidentifiedImageError

from hill_cipher import HillCipher, MAX_IMAGE_PIXELS

ImageFile.LOAD_TRUNCATED_IMAGES = False
Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS

MAX_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_PROCESSING_PIXELS = 2_000_000
SUPPORTED_IMAGE_FORMATS = {
    ".png": "PNG",
    ".jpg": "JPEG",
    ".jpeg": "JPEG",
    ".webp": "WEBP",
    ".bmp": "BMP",
}

st.set_page_config(
    page_title="Hill Cipher Locker",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="auto",
)

st.markdown(
    """
    <style>
    .stApp {
        background:
          radial-gradient(ellipse at 12% 0%, rgba(35, 91, 123, .20), transparent 38%),
          linear-gradient(145deg, #07111b 0%, #0b1420 52%, #101a28 100%);
        color: #e7eff8;
    }
    [data-testid="stSidebar"] {
        background: linear-gradient(180deg, #0d1b29 0%, #101723 100%);
        border-right: 1px solid rgba(89, 205, 190, .18);
    }
    .stApp { overflow-x: hidden; }
    div[data-baseweb="textarea"],
    div[data-baseweb="input"],
    .stTextArea textarea,
    .stTextInput input,
    .stNumberInput input,
    textarea,
    input {
        background-color: #0f172a !important;
        color: #ffffff !important;
        caret-color: #ffffff !important;
    }
    div[data-baseweb="textarea"] textarea::placeholder,
    div[data-baseweb="input"] input::placeholder,
    .stTextArea textarea::placeholder,
    .stTextInput input::placeholder,
    .stNumberInput input::placeholder,
    textarea::placeholder,
    input::placeholder {
        color: #94a3b8 !important;
        opacity: 1 !important;
    }
    textarea:disabled,
    textarea[readonly] {
        color: #ffffff !important;
        -webkit-text-fill-color: #ffffff !important;
        opacity: 1 !important;
    }
    .stButton button[kind="secondary"],
    .stButton button[data-testid="stBaseButton-secondary"] {
        color: #0f172a !important;
        font-weight: bold !important;
    }
    .stApp label,
    .stApp [data-testid="stWidgetLabel"],
    .stApp [data-testid="stWidgetLabel"] p {
        color: #cbd5e1 !important;
    }
    div[data-testid="stButton"] button,
    div[data-testid="stDownloadButton"] button {
        width: 100% !important;
        min-height: 2.7rem;
    }
    .stButton button[data-testid="stBaseButton-primary"] {
        background-color: #54d6bf !important;
        color: #07111b !important;
        font-weight: 700 !important;
    }
    .stButton button[data-testid="stBaseButton-secondary"],
    .stDownloadButton button {
        background-color: #e2e8f0 !important;
        color: #0f172a !important;
        font-weight: 700 !important;
    }
    div[data-testid="stAlert"],
    div[data-testid="stAlert"] p {
        color: #f8fafc !important;
        opacity: 1 !important;
    }
    .stSidebar [data-testid="stHorizontalBlock"] > [data-testid="column"] {
        flex: 1 1 3.5rem !important;
        min-width: 3.5rem !important;
    }
    .stApp [role="tablist"] {
        flex-wrap: wrap;
    }
    .hero {
        padding: 1.6rem 1.8rem;
        margin: .5rem 0 1.4rem;
        border: 1px solid rgba(102, 235, 205, .24);
        border-radius: 20px;
        background: linear-gradient(112deg, rgba(20, 91, 105, .85), rgba(38, 48, 101, .84), rgba(71, 45, 99, .78));
        box-shadow: 0 18px 55px rgba(0, 0, 0, .24);
    }
    .hero h1 { margin: 0; color: #f2fbff; font-size: 2.45rem; }
    .hero p { margin: .45rem 0 0; color: #c5e1ec; font-size: 1.04rem; }
    div[data-testid="stMetric"] {
        background: rgba(15, 29, 43, .76);
        border: 1px solid rgba(116, 196, 205, .17);
        padding: 1rem;
        border-radius: 14px;
    }
    .small-note { color: #a9bacb; font-size: .9rem; }
    @media (max-width: 640px) {
        .block-container {
            padding-left: .75rem;
            padding-right: .75rem;
        }
        .hero {
            padding: 1.1rem;
        }
        .hero h1 {
            font-size: 1.8rem;
        }
        .stApp [data-testid="stHorizontalBlock"] {
            flex-wrap: wrap;
        }
        .stApp [data-testid="stHorizontalBlock"] > [data-testid="column"] {
            flex: 1 1 100% !important;
            min-width: 100% !important;
        }
        .stSidebar [data-testid="stHorizontalBlock"] > [data-testid="column"] {
            flex: 1 1 3.5rem !important;
            min-width: 3.5rem !important;
        }
        .stApp [role="tablist"] {
            overflow-x: visible !important;
            flex-wrap: wrap !important;
        }
        .stApp [role="tab"] > p {
            white-space: normal;
        }
    }
    </style>
    <section class="hero">
      <h1>🔐 Hill Cipher Locker</h1>
      <p>Explore matrix-based encryption for messages and images — a hands-on cryptography lab.</p>
    </section>
    """,
    unsafe_allow_html=True,
)


def _cipher_from_state(mode: str = "text") -> HillCipher | None:
    try:
        return HillCipher(st.session_state["active_key"], mode=mode)
    except (KeyError, TypeError, ValueError):
        return None


def _png_bytes(image: Image.Image) -> bytes:
    output = BytesIO()
    png_info = None
    if image.info.get("hill_original_size"):
        from PIL.PngImagePlugin import PngInfo

        png_info = PngInfo()
        for name in (
            "hill_original_size",
            "hill_padded_pixel_count",
            "hill_original_mode",
        ):
            if name in image.info:
                png_info.add_text(name, str(image.info[name]))
    image.save(output, format="PNG", pnginfo=png_info)
    return output.getvalue()


def _decode_uploaded_image(
    filename: str, image_bytes: bytes
) -> tuple[Image.Image, bool]:
    """Validate an in-memory upload and reduce large images before use."""
    suffix = "." + filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    expected_format = SUPPORTED_IMAGE_FORMATS.get(suffix)
    if expected_format is None:
        raise ValueError("Choose a PNG, JPG, JPEG, WEBP, or BMP image.")
    if not image_bytes:
        raise ValueError("The uploaded file is empty.")
    if len(image_bytes) > MAX_UPLOAD_BYTES:
        raise ValueError("Images must be 5 MB or smaller.")

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(BytesIO(image_bytes)) as probe:
                if probe.format != expected_format:
                    raise ValueError("The file extension does not match its image format.")
                probe.verify()

            with Image.open(BytesIO(image_bytes)) as decoded:
                if decoded.width * decoded.height > MAX_IMAGE_PIXELS:
                    raise ValueError(
                        f"Images must be {MAX_IMAGE_PIXELS:,} pixels or smaller."
                    )
                decoded.load()
                if decoded.mode not in ("L", "RGB", "RGBA"):
                    raise ValueError(
                        "Image must be grayscale, RGB, or RGBA. "
                        "Convert it to one of these modes and try again."
                    )
                resized = decoded.width * decoded.height > MAX_PROCESSING_PIXELS
                if resized:
                    scale = math.sqrt(
                        MAX_PROCESSING_PIXELS / (decoded.width * decoded.height)
                    )
                    new_size = (
                        max(1, int(decoded.width * scale)),
                        max(1, int(decoded.height * scale)),
                    )
                    decoded = decoded.resize(new_size, Image.Resampling.LANCZOS)
                return decoded.copy(), resized
    except (
        Image.DecompressionBombError,
        Image.DecompressionBombWarning,
        UnidentifiedImageError,
        OSError,
    ) as error:
        raise ValueError(
            "The image could not be opened safely. Try a valid PNG, JPG, WEBP, or BMP."
        ) from error


def _wrong_key(key: np.ndarray, mode: str) -> np.ndarray:
    modulus = 26 if mode == "text" else 256
    altered = key.copy()
    for offset in range(1, modulus + 1):
        altered[0, 0] = (key[0, 0] + offset) % modulus
        if HillCipher(altered, mode=mode).is_valid_key():
            return altered
    raise ValueError("Could not make a valid alternate key.")


with st.sidebar:
    st.markdown("## 🗝️ Key studio")
    key_size = st.selectbox("Key size", [2, 3, 4], index=1, key="key_size")
    if st.button("🎲 Generate random key", use_container_width=True):
        generated = HillCipher.generate_random_key(key_size, mode="text")
        for row in range(key_size):
            for column in range(key_size):
                st.session_state[f"key_{key_size}_{row}_{column}"] = int(
                    generated[row, column]
                )

    st.caption("Enter integer values from 0 to 25. Image mode uses the same key modulo 256.")
    key_rows = []
    for row in range(key_size):
        columns = st.columns(key_size)
        key_row = []
        for column in range(key_size):
            widget_key = f"key_{key_size}_{row}_{column}"
            if widget_key not in st.session_state:
                st.session_state[widget_key] = 1 if row == column else 0
            key_row.append(
                columns[column].number_input(
                    f"K{row + 1}{column + 1}",
                    min_value=0,
                    max_value=25,
                    step=1,
                    key=widget_key,
                    label_visibility="collapsed",
                )
            )
        key_rows.append(key_row)

    st.session_state["active_key"] = np.asarray(key_rows, dtype=np.int64)
    text_cipher = _cipher_from_state("text")
    if text_cipher and text_cipher.is_valid_key():
        st.success("✅ Valid key")
        st.metric("Determinant (mod 26)", text_cipher.determinant())
        st.caption("Inverse key (mod 26)")
        st.code(np.array2string(text_cipher.mod_inverse_matrix()), language="text")
    else:
        determinant = text_cipher.determinant() if text_cipher else "—"
        st.error("❌ Invalid key (determinant not coprime)")
        st.caption(f"Determinant: {determinant}")

tabs = st.tabs(["✉️ Text Locker", "🖼️ Image Locker", "📊 Analysis", "🧠 How it works"])

with tabs[0]:
    st.subheader("Message encryption")
    st.write("Letters are converted to numbers (A=0 … Z=25), grouped, then multiplied by your key.")
    text_input = st.text_area(
        "Message or ciphertext",
        placeholder="Type a message, for example: Meet me at the library!",
        height=145,
        max_chars=5000,
        key="text_input",
    )
    encrypt_column, decrypt_column = st.columns(2)
    encrypt_clicked = encrypt_column.button(
        "🔒 Encrypt text", type="primary", use_container_width=True
    )
    decrypt_clicked = decrypt_column.button(
        "🔓 Decrypt text", use_container_width=True
    )
    if encrypt_clicked or decrypt_clicked:
        if len(text_input) > 5000:
            st.error("Text must be 5,000 characters or fewer.")
        elif not text_input.strip():
            st.warning("Enter a message first.")
        elif text_cipher is None or not text_cipher.is_valid_key():
            st.error("Choose a valid key in the sidebar before encrypting or decrypting.")
        else:
            try:
                result = (
                    text_cipher.encrypt_text(text_input)
                    if encrypt_clicked
                    else text_cipher.decrypt_text(text_input)
                )
                st.session_state["text_result"] = result
                st.session_state["text_result_label"] = (
                    "Encrypted output" if encrypt_clicked else "Decrypted output"
                )
                st.session_state["text_steps"] = text_cipher.get_steps(
                    text_input, decrypt=decrypt_clicked
                )
                st.toast("Text processed successfully.", icon="✅")
            except ValueError as error:
                st.error(str(error))
            except Exception:
                st.error("Text processing failed. Check the input and try again.")

    if "text_result" in st.session_state:
        output_label = st.session_state.get("text_result_label", "Output")
        st.session_state["text_output"] = st.session_state["text_result"]
        st.text_area(
            output_label,
            height=110,
            disabled=True,
            key="text_output",
        )
        with st.expander("🧮 Show the maths"):
            steps = st.session_state.get("text_steps", [])
            if not steps:
                st.info("Encrypt a message to see its matrix steps.")
            for index, step in enumerate(steps, start=1):
                left = np.asarray(step["input_vector"], dtype=int).reshape(-1, 1)
                key = np.asarray(step["key_matrix"], dtype=int)
                right = np.asarray(step["output_vector"], dtype=int).reshape(-1, 1)
                st.markdown(f"**Block {index}: `{step['input_text']}` → `{step['output_text']}`**")
                key_rows = [
                    " & ".join(str(value) for value in row) for row in key
                ]
                key_latex = (
                    r"\begin{bmatrix}"
                    + r" \\ ".join(key_rows)
                    + r"\end{bmatrix}"
                )
                left_latex = (
                    r"\begin{bmatrix}"
                    + r" \\ ".join(str(value) for value in left.ravel())
                    + r"\end{bmatrix}"
                )
                right_latex = (
                    r"\begin{bmatrix}"
                    + r" \\ ".join(str(value) for value in right.ravel())
                    + r"\end{bmatrix}"
                )
                key_symbol = (
                    r"K^{-1}"
                    if st.session_state["text_result_label"] == "Decrypted output"
                    else "K"
                )
                st.latex(
                    f"{key_symbol}{key_latex}\\times {left_latex} = "
                    f"{right_latex}\\pmod{{26}}"
                )

with tabs[1]:
    st.subheader("Image encryption")
    st.write("Grayscale and RGB/RGBA images are processed channel-by-channel. PNG metadata keeps the padding reversible.")
    uploaded_file = st.file_uploader(
        "Choose a PNG, JPG, JPEG, WEBP, or BMP image (maximum 5 MB)",
        type=["png", "jpg", "jpeg", "bmp", "webp"],
        key="image_upload",
    )
    if uploaded_file is not None:
        try:
            image_bytes = uploaded_file.getvalue()
            decoded, resized = _decode_uploaded_image(
                uploaded_file.name, image_bytes
            )
            st.session_state["source_image"] = decoded
            if resized:
                st.info(
                    "This large image was resized to about 2 megapixels before processing."
                )
        except ValueError as error:
            st.error(f"That image could not be opened: {error}")
        except Exception:
            st.error("That image could not be opened safely. Please choose another file.")

    source_image = st.session_state.get("source_image")
    image_cipher = _cipher_from_state("image")
    image_col1, image_col2 = st.columns(2)
    encrypt_image_clicked = image_col1.button(
        "✨ Encrypt image", type="primary", use_container_width=True
    )
    wrong_key_clicked = image_col2.button(
        "🌀 Try a wrong key", use_container_width=True
    )
    if encrypt_image_clicked:
        if source_image is None:
            st.warning("Upload a supported image first.")
        elif image_cipher is None or not image_cipher.is_valid_key():
            st.error("Choose a valid key in the sidebar before processing the image.")
        else:
            progress = st.progress(0, text="Preparing image…")
            try:
                with st.spinner("Encrypting image channels…"):
                    progress.progress(20, text="Splitting image into blocks…")
                    encrypted_image = image_cipher.encrypt_image(source_image)
                    progress.progress(75, text="Applying matrix multiplication…")
                    decrypted_image = image_cipher.decrypt_image(encrypted_image)
                    progress.progress(100, text="Image ready")
                st.session_state["encrypted_image"] = encrypted_image
                st.session_state["decrypted_image"] = decrypted_image
                st.session_state.pop("wrong_decrypted_image", None)
                st.toast("Image encrypted and round-trip checked.", icon="🔐")
            except Exception as error:
                st.error(f"Image processing failed: {error}")
            finally:
                progress.empty()
    if wrong_key_clicked:
        encrypted_image = st.session_state.get("encrypted_image")
        if encrypted_image is None:
            st.warning("Encrypt an image first.")
        elif image_cipher is None:
            st.error("The current key is not available.")
        else:
            try:
                wrong_cipher = HillCipher(
                    _wrong_key(image_cipher.key_matrix, "image"), mode="image"
                )
                st.session_state["wrong_decrypted_image"] = wrong_cipher.decrypt_image(
                    encrypted_image
                )
                st.toast("Wrong-key decryption complete — compare the result.", icon="🌀")
            except Exception as error:
                st.error(f"Could not try the alternate key: {error}")

    if source_image is not None:
        encrypted_image = st.session_state.get("encrypted_image")
        decrypted_image = st.session_state.get("decrypted_image")
        preview_cols = st.columns(3)
        preview_cols[0].image(source_image, caption="Original", use_container_width=True)
        if encrypted_image is not None:
            preview_cols[1].image(
                encrypted_image, caption="Encrypted", use_container_width=True
            )
            preview_cols[2].image(
                decrypted_image, caption="Decrypted (round-trip)", use_container_width=True
            )
            st.download_button(
                "⬇️ Download encrypted PNG",
                data=_png_bytes(encrypted_image),
                file_name="hill_cipher_encrypted.png",
                mime="image/png",
                use_container_width=True,
            )
        else:
            preview_cols[1].info("Encrypted preview appears here.")
            preview_cols[2].info("Round-trip preview appears here.")
        wrong_image = st.session_state.get("wrong_decrypted_image")
        if wrong_image is not None:
            st.image(
                wrong_image,
                caption="Wrong-key decryption (garbled output is expected)",
                width=420,
            )

with tabs[2]:
    st.subheader("Pixel distribution")
    st.write("Compare the original pixel values with the encrypted values. This illustrates the transform, not cryptographic security.")
    source_image = st.session_state.get("source_image")
    encrypted_image = st.session_state.get("encrypted_image")
    if source_image is None or encrypted_image is None:
        st.info("Upload and encrypt an image in the Image Locker tab to see its analysis.")
    else:
        original_array = np.asarray(source_image, dtype=np.uint8)
        encrypted_array = np.asarray(encrypted_image, dtype=np.uint8)
        original_channels = (
            [original_array] if source_image.mode == "L"
            else [original_array[:, :, channel] for channel in range(3)]
        )
        encrypted_channels = (
            [encrypted_array] if source_image.mode == "L"
            else [encrypted_array[:, :, channel] for channel in range(3)]
        )
        pixel_count = source_image.width * source_image.height
        correlation_values = []
        for original_channel, encrypted_channel in zip(
            original_channels, encrypted_channels
        ):
            encrypted_values = encrypted_channel.reshape(-1)[:pixel_count]
            original_values = original_channel.reshape(-1)
            if np.std(original_values) > 0 and np.std(encrypted_values) > 0:
                correlation_values.append(
                    float(np.corrcoef(original_values, encrypted_values)[0, 1])
                )

        if correlation_values:
            average_correlation = float(np.mean(correlation_values))
            label = f"{average_correlation:.4f}"
            help_text = "Mean per-channel Pearson correlation; closer to 0 means less linear similarity."
        else:
            label = "N/A"
            help_text = "Correlation is undefined for a constant image or channel."
        st.metric("Original ↔ encrypted correlation", label, help=help_text)

        figure, axes = plt.subplots(1, 2, figsize=(11, 3.8), constrained_layout=True)
        figure.patch.set_facecolor("#101a28")
        for axis, channels, title in (
            (axes[0], original_channels, "Original pixel values"),
            (axes[1], encrypted_channels, "Encrypted pixel values"),
        ):
            axis.set_facecolor("#101a28")
            colors = ["#54d6bf", "#7c9cff", "#e7a5ff"]
            for channel_index, channel in enumerate(channels):
                axis.hist(
                    channel.reshape(-1),
                    bins=32,
                    range=(0, 256),
                    color=colors[channel_index],
                    alpha=0.62,
                    label=["R / gray", "G", "B"][channel_index],
                )
            axis.set_title(title, color="#e7eff8")
            axis.set_xlabel("Pixel value", color="#a9bacb")
            axis.set_ylabel("Count", color="#a9bacb")
            axis.tick_params(colors="#a9bacb")
            axis.grid(alpha=0.15)
            if len(channels) > 1:
                axis.legend(facecolor="#172637", labelcolor="#e7eff8", framealpha=0.8)
        st.pyplot(figure, use_container_width=True)
        plt.close(figure)
        st.caption("A histogram can look broadly spread after encryption, but a Hill cipher still leaks structure and is not secure.")

with tabs[3]:
    st.subheader("The Hill cipher, one block at a time")
    st.markdown(
        """
        1. **Turn letters into numbers:** A=0, B=1, …, Z=25.
        2. **Group the numbers:** a 2×2 key handles two letters at a time.
        3. **Multiply and wrap:** multiply each column block by the key, then reduce each value modulo 26.
        4. **Reverse the multiplication:** the key must have an inverse modulo 26.
        """
    )
    st.markdown("#### Worked example: HELP → HIAT")
    st.latex(
        r"K=\begin{bmatrix}3&3\\2&5\end{bmatrix},\quad"
        r"HE=\begin{bmatrix}7\\4\end{bmatrix},\quad"
        r"K\begin{bmatrix}7\\4\end{bmatrix}"
        r"=\begin{bmatrix}33\\34\end{bmatrix}"
        r"\equiv\begin{bmatrix}7\\8\end{bmatrix}"
        r"=HI\pmod{26}"
    )
    st.latex(
        r"LP=\begin{bmatrix}11\\15\end{bmatrix},\quad"
        r"K\begin{bmatrix}11\\15\end{bmatrix}"
        r"=\begin{bmatrix}78\\97\end{bmatrix}"
        r"\equiv\begin{bmatrix}0\\19\end{bmatrix}"
        r"=AT\pmod{26}"
    )
    st.info("Padding uses X so every block has the key's size. Decryption removes trailing X padding; as with many simple teaching schemes, an actual final X is ambiguous.")
    st.markdown("#### Limitations")
    st.warning(
        "The Hill cipher is a classroom demonstration, **not real security**. "
        "It is weak against known-plaintext attacks: enough matching plaintext "
        "and ciphertext blocks can reveal the key. Image encryption also preserves "
        "some structural information and is not authenticated. Real systems use "
        "modern authenticated encryption such as AES-GCM."
    )

st.caption(
    "Educational project. The Hill cipher is not secure for real-world data. "
    "Do not upload sensitive photos or messages."
)
