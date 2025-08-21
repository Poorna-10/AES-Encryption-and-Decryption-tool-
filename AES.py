import streamlit as st
import base64
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Helper functions
def generate_aes_key(key_size_bits: int) -> bytes:
    return AESGCM.generate_key(bit_length=key_size_bits)

def encrypt_data(key: bytes, plaintext: bytes) -> (bytes, bytes, bytes):
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    tag = ciphertext[-16:]
    ct_only = ciphertext[:-16]
    return nonce, ct_only, tag

def decrypt_data(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext + tag, None)

# Streamlit UI
st.title("🔐 AES Encryption/Decryption Tool (with File Support)")
st.sidebar.header("Options")

# Select operation
operation = st.sidebar.radio("Choose operation:", ["Text Encryption/Decryption", "File Encryption/Decryption", "Key Generation"])

# Key input or generation
key_size = st.sidebar.selectbox("Select AES key size:", [128, 192, 256], index=0)
key_input_method = st.sidebar.radio("Key input method:", ["Enter manually", "Generate new"])

if key_input_method == "Generate new":
    key = generate_aes_key(key_size)
    st.sidebar.success(f"Generated {key_size}-bit AES key.")
else:
    key_text = st.sidebar.text_input("Enter secret key (hex or base64):")
    key = None
    if key_text:
        try:
            if all(c in "0123456789abcdefABCDEF" for c in key_text.strip()):
                key = bytes.fromhex(key_text.strip())
            else:
                key = base64.b64decode(key_text.strip())
            if len(key) * 8 != key_size:
                st.sidebar.error("Key length does not match selected AES key size.")
                key = None
        except Exception:
            st.sidebar.error("Invalid key format.")

# Text encryption/decryption
if operation == "Text Encryption/Decryption":
    st.subheader("📝 Text Encryption/Decryption")
    mode = st.radio("Select mode:", ["Encrypt", "Decrypt"])
    
    if mode == "Encrypt":
        plaintext = st.text_area("Enter plaintext:")
        if st.button("Encrypt") and plaintext and key:
            nonce, ciphertext, tag = encrypt_data(key, plaintext.encode())
            bundle = base64.b64encode(nonce + ciphertext + tag).decode()
            st.success("Encryption successful!")
            st.code(f"Ciphertext (Hex): {ciphertext.hex()}")
            st.code(f"Ciphertext (Base64): {base64.b64encode(ciphertext).decode()}")
            st.code(f"Tag (Hex): {tag.hex()}")
            st.code(f"Bundle (Nonce|Ciphertext|Tag, Base64): {bundle}")
    else:
        ct_b64 = st.text_area("Enter bundle (Base64, Nonce|Ciphertext|Tag):")
        if st.button("Decrypt") and ct_b64 and key:
            try:
                raw = base64.b64decode(ct_b64)
                nonce, ct_tag = raw[:12], raw[12:]
                ciphertext, tag = ct_tag[:-16], ct_tag[-16:]
                decrypted = decrypt_data(key, nonce, ciphertext, tag)
                st.success("Decryption successful!")
                st.code(decrypted.decode())
            except Exception as e:
                st.error(f"Decryption failed: {str(e)}")

# File encryption/decryption
elif operation == "File Encryption/Decryption":
    st.subheader("📂 File Encryption/Decryption")
    file_mode = st.radio("Select mode:", ["Encrypt File", "Decrypt File"])
    
    if file_mode == "Encrypt File":
        uploaded = st.file_uploader("Upload file to encrypt:", type=None)
        if uploaded and key:
            data = uploaded.read()
            nonce, ciphertext, tag = encrypt_data(key, data)
            bundle = nonce + ciphertext + tag
            st.download_button("Download Encrypted File", bundle, file_name=uploaded.name + ".enc")
            st.success("File encrypted successfully!")
    else:
        uploaded = st.file_uploader("Upload file to decrypt (.enc):", type=None)
        if uploaded and key:
            raw = uploaded.read()
            try:
                nonce, ct_tag = raw[:12], raw[12:]
                ciphertext, tag = ct_tag[:-16], ct_tag[-16:]
                decrypted = decrypt_data(key, nonce, ciphertext, tag)
                st.download_button("Download Decrypted File", decrypted, file_name="decrypted_output")
                st.success("File decrypted successfully!")
            except Exception as e:
                st.error(f"Decryption failed: {str(e)}")

# Key generation and export
elif operation == "Key Generation":
    st.subheader("🔑 Generate AES Key")
    new_key = generate_aes_key(key_size)
    st.success(f"Generated {key_size}-bit AES key.")
    st.code(f"Key (Hex): {new_key.hex()}")
    st.code(f"Key (Base64): {base64.b64encode(new_key).decode()}")
    st.download_button("Download Key (Hex)", new_key.hex(), file_name=f"aes_{key_size}_key.txt")
    st.download_button("Download Key (Base64)", base64.b64encode(new_key), file_name=f"aes_{key_size}_key.b64")

# Security Notes
st.info("⚠️ Security Notes: AES-GCM provides confidentiality + integrity. Do not reuse the same (key, nonce) pair. Keys must remain secret and stored securely.")

# =====================
# FULL APP WITH MESSAGE + FILE ENCRYPT/DECRYPT, HEX/BASE64, KEY GEN, PASSPHRASE KDF (scrypt)
# =====================

import os
import io
import time
import base64
import struct
import streamlit as st
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.backends import default_backend

"""
AES-GCM Streamlit App (Message + File)
- AES (symmetric block cipher) with key sizes 128/192/256 bits.
- GCM (AEAD): confidentiality + integrity (auth tag) with AAD support.
- No padding required in GCM (unlike CBC/ECB). AES block size: 128 bits; rounds: 10/12/14 for 128/192/256-bit keys.
- Security: Never reuse (key, nonce) pair; store nonce (12B) with ciphertext; do not log keys in production.
- Key sources: Random key (hex), Custom hex key, or Passphrase-derived key (scrypt KDF).
- File format: .agcm binary with header storing magic, version, key size, KDF info, salt, nonce, AAD, ciphertext, tag.
"""

# ----------------------
# Page Setup & Styling
# ----------------------
st.set_page_config(
    page_title="🔐 AES-GCM Tool (128/192/256) — Message + File",
    page_icon="🔐",
    layout="wide",
)

st.markdown(
    """
    <style>
        .main-header {
            background: linear-gradient(90deg, #667eea 0%, #764ba2 100%);
            padding: 2rem; border-radius: 10px; text-align: center; color: white; margin-bottom: 2rem;
        }
        .encrypt-section {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            padding: 1.5rem; border-radius: 15px; color: white; margin: 1rem 0;
        }
        .decrypt-section {
            background: linear-gradient(135deg, #f093fb 0%, #f5576c 100%);
            padding: 1.5rem; border-radius: 15px; color: white; margin: 1rem 0;
        }
        .success-box {
            background: linear-gradient(135deg, #56ab2f 0%, #a8e6cf 100%);
            padding: 1rem; border-radius: 10px; color: white; margin: 1rem 0;
        }
        .error-box {
            background: linear-gradient(135deg, #ff416c 0%, #ff4b2b 100%);
            padding: 1rem; border-radius: 10px; color: white; margin: 1rem 0;
        }
        .tip { font-size: 0.9rem; opacity: 0.9; }
    </style>
    """,
    unsafe_allow_html=True,
)

# ----------------------
# Crypto Helpers
# ----------------------
TAG_LEN = 16  # GCM authentication tag length (128-bit)
MAGIC = b"AGCM"  # file magic
VERSION = 1


def aes_encrypt(key: bytes, plaintext: bytes, aad: bytes = b""):
    """Encrypt using AES-GCM.

    Returns: (nonce, ciphertext, tag)
    - nonce: 12 bytes (96-bit)
    - ciphertext: bytes
    - tag: 16 bytes (128-bit)
    """
    nonce = os.urandom(12)  # 96-bit nonce per NIST recommendation
    aesgcm = AESGCM(key)
    ct_and_tag = aesgcm.encrypt(nonce, plaintext, aad)  # returns ciphertext||tag
    ciphertext, tag = ct_and_tag[:-TAG_LEN], ct_and_tag[-TAG_LEN:]
    return nonce, ciphertext, tag


def aes_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b""):
    """Decrypt using AES-GCM. Raises exception if authentication fails."""
    aesgcm = AESGCM(key)
    combined = ciphertext + tag
    plaintext = aesgcm.decrypt(nonce, combined, aad)
    return plaintext


def to_hex(b: bytes) -> str:
    return b.hex()


def from_hex(s: str) -> bytes:
    return bytes.fromhex(s.strip())


def to_b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def from_b64(s: str) -> bytes:
    return base64.b64decode(s.strip())


# ----------------------
# KDF (scrypt) Helpers
# ----------------------
DEFAULT_SALT_LEN = 16


def scrypt_derive_key(passphrase: str, key_len: int, salt: bytes, n: int = 2**14, r: int = 8, p: int = 1) -> bytes:
    kdf = Scrypt(salt=salt, length=key_len, n=n, r=r, p=p, backend=default_backend())
    return kdf.derive(passphrase.encode("utf-8"))


# ----------------------
# .agcm File Envelope Helpers (binary format)
# Format:
#   4  bytes: MAGIC = b'AGCM'
#   1  byte : VERSION (uint8)
#   1  byte : key_len (16/24/32)
#   1  byte : kdf_flag (0 = none/raw key, 1 = scrypt)
#   2  bytes: salt_len (uint16, BE)  [0 if none]
#   salt_len bytes: salt
#   12 bytes: nonce
#   4  bytes: aad_len (uint32, BE)
#   aad_len bytes: aad
#   8  bytes: ct_len (uint64, BE)
#   ct_len bytes: ciphertext
#   16 bytes: tag
# Note: for large files this is efficient and stream-friendly.
# ----------------------

def pack_agcm(key_len: int, kdf_flag: int, salt: bytes, nonce: bytes, aad: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    if key_len not in (16, 24, 32):
        raise ValueError("Invalid key length")
    if len(nonce) != 12:
        raise ValueError("Nonce must be 12 bytes")
    if len(tag) != TAG_LEN:
        raise ValueError("Tag must be 16 bytes")

    salt = salt or b""
    aad = aad or b""

    blob = io.BytesIO()
    blob.write(MAGIC)
    blob.write(struct.pack("!B", VERSION))
    blob.write(struct.pack("!B", key_len))
    blob.write(struct.pack("!B", kdf_flag))
    blob.write(struct.pack("!H", len(salt)))
    blob.write(salt)
    blob.write(nonce)
    blob.write(struct.pack("!I", len(aad)))
    blob.write(aad)
    blob.write(struct.pack("!Q", len(ciphertext)))
    blob.write(ciphertext)
    blob.write(tag)
    return blob.getvalue()


def unpack_agcm(data: bytes):
    bio = io.BytesIO(data)
    if bio.read(4) != MAGIC:
        raise ValueError("Not an AGCM file")
    version = struct.unpack("!B", bio.read(1))[0]
    if version != VERSION:
        raise ValueError(f"Unsupported version: {version}")
    key_len = struct.unpack("!B", bio.read(1))[0]
    kdf_flag = struct.unpack("!B", bio.read(1))[0]
    salt_len = struct.unpack("!H", bio.read(2))[0]
    salt = bio.read(salt_len)
    nonce = bio.read(12)
    aad_len = struct.unpack("!I", bio.read(4))[0]
    aad = bio.read(aad_len)
    ct_len = struct.unpack("!Q", bio.read(8))[0]
    ciphertext = bio.read(ct_len)
    tag = bio.read(TAG_LEN)
    return {
        "key_len": key_len,
        "kdf_flag": kdf_flag,
        "salt": salt,
        "nonce": nonce,
        "aad": aad,
        "ciphertext": ciphertext,
        "tag": tag,
    }


# ----------------------
# Header + Security Notes
# ----------------------
st.markdown(
    """
    <div class="main-header">
        <h1>🔐 AES-GCM Encryption Tool — Messages & Files</h1>
        <p>Symmetric AES (128/192/256) • GCM (AEAD) • Hex/Base64 • AAD • KDF (scrypt) • .agcm envelope</p>
    </div>
    """,
    unsafe_allow_html=True,
)

st.info(
    """
    **How this works**
    - AES is a *symmetric* 128-bit block cipher; rounds: **10/12/14** for **128/192/256-bit** keys.
    - Using **GCM** ⇒ authenticated encryption: *confidentiality + integrity*. **No padding required.**
    - **Never reuse the same (key, nonce) pair.** Store/transport nonce with ciphertext.
    - Key sources: **Random**, **Custom Hex**, or **Passphrase (scrypt KDF)** with random salt.
    - File output is a portable **.agcm** binary bundle: includes header + nonce + AAD + ciphertext + tag (+ KDF salt if used).
    """
)

# ----------------------
# Utility: Key generation panel
# ----------------------
with st.expander("🔑 Generate a random key (copy as hex)"):
    colg1, colg2 = st.columns(2)
    with colg1:
        gen_bits = st.selectbox("Key size", [128, 192, 256], index=2, key="gen_bits")
    with colg2:
        if st.button("Generate Key", key="gen_btn"):
            gen_bytes = {128:16, 192:24, 256:32}[gen_bits]
            rnd_key = os.urandom(gen_bytes)
            st.code(to_hex(rnd_key), language="text")
            st.caption(f"Length: {gen_bytes} bytes ({gen_bits} bits)")

# ----------------------
# Navigation
# ----------------------
page = st.selectbox("Choose Operation", ["🔒 Encrypt", "🔓 Decrypt"]) 

# Common controls builder

def key_controls(prefix: str = ""):
    colk1, colk2 = st.columns(2)
    with colk1:
        key_len_bits = st.selectbox(prefix + " AES Key Size", [128, 192, 256], index=2, key=prefix+"_bits")
    key_len_bytes = {128: 16, 192: 24, 256: 32}[key_len_bits]

    with colk2:
        key_source = st.radio(prefix + " Key Source:", ["🎲 Random Key", "🔑 Custom Hex Key", "🔐 Passphrase (scrypt)"], key=prefix+"_ksrc")

    kdf_params = None
    custom_hex = None
    passphrase = None

    if key_source == "🔑 Custom Hex Key":
        custom_hex = st.text_input(
            prefix + f" Enter {key_len_bytes*2}-character hex key:",
            max_chars=key_len_bytes * 2,
            key=prefix+"_hex",
        )
    elif key_source == "🔐 Passphrase (scrypt)":
        with st.container():
            passphrase = st.text_input(prefix + " Passphrase:", type="password", key=prefix+"_pwd")
            salt_len = st.number_input(prefix + " Salt length (bytes)", min_value=8, max_value=64, value=DEFAULT_SALT_LEN, step=1, key=prefix+"_saltlen")
            colp1, colp2, colp3 = st.columns(3)
            with colp1:
                n_pow = st.selectbox("scrypt N (2^x)", [14, 15, 16, 17, 18], index=0, key=prefix+"_npow")
            with colp2:
                r = st.number_input("scrypt r", min_value=1, max_value=16, value=8, step=1, key=prefix+"_r")
            with colp3:
                p = st.number_input("scrypt p", min_value=1, max_value=16, value=1, step=1, key=prefix+"_p")
            kdf_params = {"n": 2**n_pow, "r": int(r), "p": int(p), "salt_len": int(salt_len)}

    return key_len_bits, key_len_bytes, key_source, custom_hex, passphrase, kdf_params


# ----------------------
# ENCRYPT
# ----------------------
if page == "🔒 Encrypt":
    st.markdown(
        """
        <div class="encrypt-section">
            <h2>🔒 Encryption</h2>
            <p>Encrypt messages or files with AES-GCM</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    tab_msg, tab_file = st.tabs(["📝 Message", "📁 File"]) 

    # ===== Message Encrypt =====
    with tab_msg:
        message = st.text_area("💬 Enter your message:", height=140, placeholder="Type your secret message here…")
        aad = st.text_input("🛡️ AAD (optional):")
        key_len_bits, key_len_bytes, key_source, custom_hex, passphrase, kdf_params = key_controls(prefix="enc_msg")

        if st.button("🔒 ENCRYPT MESSAGE", type="primary", key="btn_enc_msg"):
            if not message.strip():
                st.error("⚠️ Please enter a message to encrypt!")
                st.stop()
            try:
                # Build key
                salt = b""
                if key_source == "🎲 Random Key":
                    key = os.urandom(key_len_bytes)
                elif key_source == "🔑 Custom Hex Key":
                    if not custom_hex or len(custom_hex) != key_len_bytes * 2:
                        st.error(f"❌ Custom key must be exactly {key_len_bytes*2} hex characters!")
                        st.stop()
                    try:
                        key = from_hex(custom_hex)
                    except ValueError:
                        st.error("❌ Invalid hex format in custom key!")
                        st.stop()
                else:  # Passphrase (scrypt)
                    if not passphrase:
                        st.error("❌ Passphrase required for KDF")
                        st.stop()
                    salt = os.urandom(kdf_params["salt_len"])
                    key = scrypt_derive_key(passphrase, key_len_bytes, salt, kdf_params["n"], kdf_params["r"], kdf_params["p"])

                data = message.encode("utf-8")
                aad_bytes = aad.encode("utf-8") if aad else b""

                start_time = time.time()
                nonce, ciphertext, tag = aes_encrypt(key, data, aad_bytes)
                enc_ms = (time.time() - start_time) * 1000

                st.markdown(
                    """
                    <div class="success-box">
                        <h3>✅ Encryption Successful!</h3>
                        <p>Never reuse a (key, nonce) pair.</p>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

                col1, col2 = st.columns(2)
                with col1:
                    st.text_area("🔑 Key (Hex):", value=to_hex(key), height=100)
                    st.text_area("🎲 Nonce (Hex, 12B):", value=to_hex(nonce))
                    if key_source == "🔐 Passphrase (scrypt)":
                        st.text_area("🧂 Salt (Hex):", value=to_hex(salt))
                with col2:
                    st.text_area("🔒 Ciphertext (Hex):", value=to_hex(ciphertext), height=130)
                    st.text_area("🏷️ Tag (Hex, 16B):", value=to_hex(tag), height=80)

                st.text_area("🔒 Ciphertext (Base64):", value=to_b64(ciphertext), height=110)

                bundle = to_b64(nonce + ciphertext + tag)
                st.code(bundle, language="text")
                st.caption("📦 Portable bundle (Base64 of Nonce || Ciphertext || Tag)")
                st.metric("⚡ Encryption Time", f"{enc_ms:.2f} ms")

            except Exception as e:
                st.markdown(
                    f"""
                    <div class=\"error-box\"> 
                        <h3>❌ Encryption Failed</h3>
                        <p>Error: {str(e)}</p>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

    # ===== File Encrypt =====
    with tab_file:
        up = st.file_uploader("📁 Choose a file to encrypt", type=None)
        aad_f = st.text_input("🛡️ AAD (optional):", key="aad_file_enc")
        key_len_bits, key_len_bytes, key_source, custom_hex, passphrase, kdf_params = key_controls(prefix="enc_file")

        if st.button("🔒 ENCRYPT FILE", type="primary", key="btn_enc_file"):
            if not up:
                st.error("⚠️ Please upload a file to encrypt!")
                st.stop()
            try:
                file_data = up.read()
                # Key
                salt = b""
                if key_source == "🎲 Random Key":
                    key = os.urandom(key_len_bytes)
                elif key_source == "🔑 Custom Hex Key":
                    if not custom_hex or len(custom_hex) != key_len_bytes * 2:
                        st.error(f"❌ Custom key must be exactly {key_len_bytes*2} hex characters!")
                        st.stop()
                    key = from_hex(custom_hex)
                else:
                    if not passphrase:
                        st.error("❌ Passphrase required for KDF")
                        st.stop()
                    salt = os.urandom(kdf_params["salt_len"])
                    key = scrypt_derive_key(passphrase, key_len_bytes, salt, kdf_params["n"], kdf_params["r"], kdf_params["p"])

                aad_bytes = aad_f.encode("utf-8") if aad_f else b""

                start_time = time.time()
                nonce, ciphertext, tag = aes_encrypt(key, file_data, aad_bytes)
                enc_ms = (time.time() - start_time) * 1000

                agcm_bytes = pack_agcm(
                    key_len=key_len_bytes,
                    kdf_flag=1 if key_source == "🔐 Passphrase (scrypt)" else 0,
                    salt=salt,
                    nonce=nonce,
                    aad=aad_bytes,
                    ciphertext=ciphertext,
                    tag=tag,
                )

                out_name = (up.name or "encrypted") + ".agcm"
                st.download_button("⬇️ Download Encrypted .agcm", data=agcm_bytes, file_name=out_name, mime="application/octet-stream")

                st.markdown(
                    """
                    <div class="success-box">
                        <h3>✅ File Encrypted!</h3>
                        <p>Saved as .agcm (includes header + salt if KDF used + nonce + AAD + ciphertext + tag).</p>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

                colf1, colf2, colf3 = st.columns(3)
                with colf1:
                    st.metric("📦 Input Size", f"{len(file_data)} B")
                with colf2:
                    st.metric("🔒 Output Size", f"{len(agcm_bytes)} B")
                with colf3:
                    st.metric("⚡ Time", f"{enc_ms:.2f} ms")

                # Show key/nonces for learning (avoid in production)
                st.text_area("🔑 Key (Hex)", value=to_hex(key), height=100)
                st.text_area("🎲 Nonce (Hex, 12B)", value=to_hex(nonce))
                if key_source == "🔐 Passphrase (scrypt)":
                    st.text_area("🧂 Salt (Hex)", value=to_hex(salt))

            except Exception as e:
                st.error(f"❌ {e}")

# ----------------------
# DECRYPT
# ----------------------
else:
    st.markdown(
        """
        <div class="decrypt-section">
            <h2>🔓 Decryption</h2>
            <p>Decrypt messages or .agcm files</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    tab_msg, tab_file = st.tabs(["📝 Message", "📁 File (.agcm)"]) 

    # ===== Message Decrypt =====
    with tab_msg:
        subtab_sep, subtab_b64 = st.tabs(["Fields (hex)", "Bundle (base64)"])

        # Separate fields (hex)
        with subtab_sep:
            col1, col2 = st.columns(2)
            with col1:
                key_hex = st.text_area("🔑 Key (Hex):", height=100, help="16/24/32-byte key in hex")
                nonce_hex = st.text_area("🎲 Nonce (Hex):", help="24 hex chars = 12 bytes")
                tag_hex = st.text_area("🏷️ Tag (Hex):", help="32 hex chars = 16 bytes")
            with col2:
                ciphertext_hex = st.text_area("🔒 Ciphertext (Hex):", height=130, help="Encrypted message in hex")
                aad_decrypt = st.text_input("🛡️ AAD (if used):", help="Leave empty if no AAD was used")

            if st.button("🔓 DECRYPT (Fields)", type="primary"):
                if not all([key_hex.strip(), nonce_hex.strip(), tag_hex.strip(), ciphertext_hex.strip()]):
                    st.error("⚠️ Key, Nonce, Tag, and Ciphertext are required!")
                else:
                    try:
                        key = from_hex(key_hex)
                        nonce = from_hex(nonce_hex)
                        tag = from_hex(tag_hex)
                        ciphertext = from_hex(ciphertext_hex)
                        aad_bytes = aad_decrypt.encode("utf-8") if aad_decrypt else b""

                        if len(key) not in (16, 24, 32):
                            st.error("❌ Key must be exactly 16/24/32 bytes (32/48/64 hex chars)")
                            st.stop()
                        if len(nonce) != 12:
                            st.error("❌ Nonce must be exactly 12 bytes (24 hex chars)")
                            st.stop()
                        if len(tag) != TAG_LEN:
                            st.error(f"❌ Tag must be exactly {TAG_LEN} bytes (32 hex chars)")
                            st.stop()

                        start = time.time()
                        plaintext = aes_decrypt(key, nonce, ciphertext, tag, aad_bytes)
                        dec_ms = (time.time() - start) * 1000

                        try:
                            msg = plaintext.decode("utf-8")
                        except UnicodeDecodeError:
                            msg = f"(binary) {to_hex(plaintext)}"

                        st.markdown("""<div class=\"success-box\"><h3>🎉 Decryption Successful!</h3></div>""", unsafe_allow_html=True)
                        st.text_area("📖 Decrypted Message:", value=msg, height=160)
                        st.metric("⚡ Decryption Time", f"{dec_ms:.4f} ms")
                    except Exception as e:
                        st.markdown(
                            f"""
                            <div class=\"error-box\">
                                <h3>❌ Decryption Failed</h3>
                                <p>Error: {str(e)}</p>
                                <p><small>Please verify all inputs (key, nonce, tag, AAD).</small></p>
                            </div>
                            """,
                            unsafe_allow_html=True,
                        )

        # Bundle (base64)
        with subtab_b64:
            bundle_b64 = st.text_area("📦 Bundle (Base64 of Nonce||Ciphertext||Tag):", height=120)
            key_hex_b64 = st.text_area("🔑 Key (Hex):", height=100)
            aad_b64 = st.text_input("🛡️ AAD (if used):")
            if st.button("🔓 DECRYPT (Bundle)"):
                try:
                    key = from_hex(key_hex_b64)
                    blob = from_b64(bundle_b64)
                    if len(blob) < 12 + TAG_LEN:
                        raise ValueError("Bundle too short.")
                    nonce = blob[:12]
                    tag = blob[-TAG_LEN:]
                    ciphertext = blob[12:-TAG_LEN]
                    plaintext = aes_decrypt(key, nonce, ciphertext, tag, aad_b64.encode() if aad_b64 else b"")
                    try:
                        msg = plaintext.decode("utf-8")
                    except UnicodeDecodeError:
                        msg = f"(binary) {to_hex(plaintext)}"
                    st.success("Decryption OK")
                    st.text_area("📖 Decrypted Message:", value=msg, height=160)
                except Exception as e:
                    st.error(f"❌ {e}")

    # ===== File Decrypt =====
    with tab_file:
        up_agcm = st.file_uploader("📁 Select .agcm file to decrypt", type=["agcm"], key="dec_file_up")
        key_mode = st.radio("Key Mode used during encryption:", ["Raw key (Random/Custom Hex)", "Passphrase (scrypt)"], index=0)

        key_hex_input = None
        passphrase_input = None
        kdf_params_dec = None

        if key_mode == "Raw key (Random/Custom Hex)":
            key_hex_input = st.text_input("🔑 Key (Hex):", help="Exact key used for encryption (16/24/32 bytes in hex)")
        else:
            passphrase_input = st.text_input("🔐 Passphrase:", type="password")
            # We will read KDF params and salt from the .agcm header; only N/r/p might differ across apps.
            # For this demo we assume same defaults; if different, encode them into header as well.

        if st.button("🔓 DECRYPT FILE", type="primary", key="btn_dec_file"):
            if not up_agcm:
                st.error("⚠️ Please upload a .agcm file!")
                st.stop()
            try:
                blob = up_agcm.read()
                meta = unpack_agcm(blob)

                key_len = meta["key_len"]
                kdf_flag = meta["kdf_flag"]
                salt = meta["salt"]
                nonce = meta["nonce"]
                aad = meta["aad"]
                ciphertext = meta["ciphertext"]
                tag = meta["tag"]

                if kdf_flag == 0:
                    if not key_hex_input:
                        st.error("❌ Provide the raw key (hex) used for encryption.")
                        st.stop()
                    key = from_hex(key_hex_input)
                    if len(key) != key_len:
                        st.error(f"❌ Provided key is {len(key)} bytes, expected {key_len} bytes.")
                        st.stop()
                else:
                    if not passphrase_input:
                        st.error("❌ Passphrase required for KDF decryption.")
                        st.stop()
                    # Use the demo defaults (N=2^14, r=8, p=1); they match the encrypt side unless user changed.
                    key = scrypt_derive_key(passphrase_input, key_len, salt, 2**14, 8, 1)

                start = time.time()
                plaintext = aes_decrypt(key, nonce, ciphertext, tag, aad)
                dec_ms = (time.time() - start) * 1000

                # Offer download of decrypted file
                base_name = up_agcm.name[:-5] if up_agcm.name.endswith('.agcm') else up_agcm.name
                dl_name = f"{base_name}.decrypted"
                st.download_button("⬇️ Download Decrypted File", data=plaintext, file_name=dl_name, mime="application/octet-stream")

                st.markdown("""<div class=\"success-box\"><h3>🎉 File Decrypted!</h3></div>""", unsafe_allow_html=True)
                coldf1, coldf2, coldf3 = st.columns(3)
                with coldf1:
                    st.metric("📦 Cipher Size", f"{len(ciphertext)} B")
                with coldf2:
                    st.metric("📄 Plain Size", f"{len(plaintext)} B")
                with coldf3:
                    st.metric("⚡ Time", f"{dec_ms:.2f} ms")

            except Exception as e:
                st.error(f"❌ {e}")

# ----------------------
# Footer
# ----------------------
st.markdown("---")
st.markdown(
    "<div style='text-align: center; color: gray;'>🔐 AES-GCM Tool | AES-128/192/256 • GCM (AEAD) • Message & File • Hex/Base64 • scrypt KDF • .agcm format</div>",
    unsafe_allow_html=True,
)
