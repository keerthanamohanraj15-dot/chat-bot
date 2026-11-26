import streamlit as st
import ollama
import sqlite3
import hashlib
import hmac
import io
import os
import tempfile
from datetime import datetime
from pypdf import PdfReader


# =========================================================
# MOCHI AI - CONFIGURATION
# =========================================================

st.set_page_config(
    page_title="Mochi AI",
    page_icon="🎀",
    layout="wide",
    initial_sidebar_state="expanded"
)

DB_NAME = "mochi.db"
DEFAULT_MODEL = "llama3.2"
VISION_MODEL = "llava"


# =========================================================
# CUSTOM UI
# =========================================================

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

html, body, [class*="css"] {
    font-family: 'Inter', sans-serif;
}

.stApp {
    background: linear-gradient(135deg, #101020, #19152e, #17172b);
    color: #ffffff;
}

header[data-testid="stHeader"] {
    background: transparent;
}

section[data-testid="stSidebar"] {
    background: #171629;
    border-right: 1px solid #393254;
}

.mochi-header {
    background: linear-gradient(120deg, #8b5cf6, #d946ef);
    padding: 25px;
    border-radius: 20px;
    color: white;
    margin-bottom: 20px;
    text-align: center;
}

.mochi-header h1 {
    font-size: 38px;
    margin-bottom: 5px;
    font-weight: 800;
}

.mochi-header p {
    font-size: 14px;
    opacity: .95;
}

.feature-card {
    background: #25223e;
    padding: 18px;
    border-radius: 15px;
    border: 1px solid #453d62;
    min-height: 125px;
    margin-bottom: 10px;
}

.stButton button, .stDownloadButton button {
    border-radius: 12px;
    border: 1px solid #7656bd;
    background: #7656bd;
    color: white;
    font-weight: 600;
}

.stButton button:hover, .stDownloadButton button:hover {
    background: #9b70e8;
    border-color: #9b70e8;
    color: white;
}

.stTextInput input, .stChatInput textarea {
    border-radius: 12px;
}

[data-testid="stChatMessage"] {
    border-radius: 15px;
    border: 1px solid #393254;
    background: #211e37;
    padding: 12px;
}

.welcome {
    text-align: center;
    padding: 30px 10px;
}

.welcome h2 {
    color: #d8b4fe;
    font-size: 30px;
}

.welcome p {
    color: #c4b5fd;
}

.small-note {
    color: #c4b5fd;
    font-size: 12px;
}
</style>
""", unsafe_allow_html=True)


# =========================================================
# DATABASE
# =========================================================

def get_db():
    return sqlite3.connect(DB_NAME, check_same_thread=False)


def init_db():
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS chats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                role TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT
            )
        """)


def hash_password(password):
    """Create a salted PBKDF2 password hash."""
    salt = os.urandom(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        200000
    )
    return salt.hex() + "$" + password_hash.hex()


def verify_password(password, stored_hash):
    """
    Verify new PBKDF2 hashes.
    Also supports the older SHA-256 format from the first version
    of this project and upgrades it after a successful login.
    """
    if not stored_hash:
        return False

    # New PBKDF2 format: salt$hash
    if "$" in stored_hash:
        try:
            salt_hex, hash_hex = stored_hash.split("$", 1)
            salt = bytes.fromhex(salt_hex)
            new_hash = hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                salt,
                200000
            )
            return hmac.compare_digest(new_hash.hex(), hash_hex)
        except (ValueError, TypeError):
            return False

    # Old SHA-256 format: upgrade it when the user logs in.
    old_hash = hashlib.sha256(password.encode("utf-8")).hexdigest()
    if hmac.compare_digest(old_hash, stored_hash):
        return True

    return False


def signup(username, password):
    try:
        with get_db() as conn:
            conn.execute(
                "INSERT INTO users (username, password) VALUES (?, ?)",
                (username, hash_password(password))
            )
        return True
    except sqlite3.IntegrityError:
        return False


def login(username, password):
    with get_db() as conn:
        result = conn.execute(
            "SELECT password FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        if result is None:
            return False

        stored_hash = result[0]

        if not verify_password(password, stored_hash):
            return False

        # Upgrade old SHA-256 hashes to PBKDF2 after successful login.
        if "$" not in stored_hash:
            conn.execute(
                "UPDATE users SET password = ? WHERE username = ?",
                (hash_password(password), username)
            )

        return True


def save_message(username, role, message):
    with get_db() as conn:
        conn.execute("""
            INSERT INTO chats (username, role, message, created_at)
            VALUES (?, ?, ?, ?)
        """, (
            username,
            role,
            message,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))


def get_history(username):
    with get_db() as conn:
        rows = conn.execute("""
            SELECT role, message
            FROM chats
            WHERE username = ?
            ORDER BY id ASC
        """, (username,)).fetchall()

    return [{"role": row[0], "content": row[1]} for row in rows]


def clear_history(username):
    with get_db() as conn:
        conn.execute(
            "DELETE FROM chats WHERE username = ?",
            (username,)
        )


init_db()


# =========================================================
# SESSION STATE
# =========================================================

defaults = {
    "user": None,
    "messages": [],
    "pdf_context": "",
    "pdf_name": "",
    "language": "English",
    "model": DEFAULT_MODEL,
    "pending_question": "",
    "voice_text": ""
}

for key, value in defaults.items():
    if key not in st.session_state:
        st.session_state[key] = value


# =========================================================
# OLLAMA MODEL CHECK
# =========================================================

def get_models():
    try:
        response = ollama.list()
        available = []

        for item in response.models:
            model_name = getattr(item, "model", None)

            if model_name is None and isinstance(item, dict):
                model_name = item.get("model") or item.get("name")

            if model_name:
                available.append(model_name)

        return available
    except Exception:
        return []


# =========================================================
# PDF PROCESSING
# =========================================================

def read_pdf(uploaded_file):
    reader = PdfReader(io.BytesIO(uploaded_file.getvalue()))
    pages_text = []

    for page in reader.pages:
        pages_text.append(page.extract_text() or "")

    return "\n".join(pages_text).strip()


# =========================================================
# VOICE INPUT
# =========================================================

def transcribe_audio(audio_file):
    temp_path = None

    try:
        from faster_whisper import WhisperModel

        model = WhisperModel(
            "base",
            device="cpu",
            compute_type="int8"
        )

        with tempfile.NamedTemporaryFile(
            suffix=".wav",
            delete=False
        ) as temp:
            temp.write(audio_file.getvalue())
            temp_path = temp.name

        segments, _ = model.transcribe(temp_path)
        transcript = " ".join(segment.text for segment in segments)

        return transcript.strip()

    except Exception as error:
        st.error(f"Voice transcription error: {error}")
        return ""

    finally:
        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)


# =========================================================
# MOCHI AI RESPONSE
# =========================================================

def ask_mochi(question, image=None):
    system_prompt = f"""
You are MOCHI, a friendly and intelligent AI assistant.

Personality:
- Be friendly, helpful and professional.
- Explain concepts in simple language.
- Use headings and bullet points when useful.
- Give practical examples.
- Be accurate. Admit when you are unsure.

Language:
Respond in {st.session_state.language}.
If the user asks in Tamil, understand and respond in Tamil.
If the user asks in English, understand and respond in English.

Uploaded PDF context:
{st.session_state.pdf_context[:15000]}

Use the uploaded PDF when the question relates to it.
Do not invent information that is not present in the document.
"""

    messages = [
        {"role": "system", "content": system_prompt}
    ]

    # The latest user question is already in session_state.messages.
    # Exclude it here because it is added separately below.
    previous_messages = st.session_state.messages[-13:-1]

    for msg in previous_messages:
        if msg["role"] in ("user", "assistant"):
            messages.append({
                "role": msg["role"],
                "content": msg["content"]
            })

    user_message = {
        "role": "user",
        "content": question
    }

    if image is not None:
        user_message["images"] = [image]

    messages.append(user_message)

    selected_model = (
        VISION_MODEL if image is not None
        else st.session_state.model
    )

    response = ollama.chat(
        model=selected_model,
        messages=messages
    )

    return response["message"]["content"]


# =========================================================
# LOGIN / SIGNUP PAGE
# =========================================================

if not st.session_state.user:
    st.markdown("""
    <div class="mochi-header">
        <h1>🎀 MOCHI AI</h1>
        <p>Your Personal Smart AI Assistant</p>
    </div>
    """, unsafe_allow_html=True)

    st.markdown(
        "<div class='welcome'>"
        "<h2>Welcome to Mochi!</h2>"
        "<p>Your intelligent AI companion is waiting for you ✨</p>"
        "</div>",
        unsafe_allow_html=True
    )

    choice = st.radio(
        "Account",
        ["Login", "Sign Up"],
        horizontal=True
    )

    with st.form("auth_form"):
        username = st.text_input("Username").strip()
        password = st.text_input("Password", type="password")

        confirm = ""
        if choice == "Sign Up":
            confirm = st.text_input(
                "Confirm Password",
                type="password"
            )

        submitted = st.form_submit_button(
            choice,
            use_container_width=True
        )

        if submitted:
            if not username or not password:
                st.error("Please enter your username and password.")

            elif choice == "Sign Up":
                if len(password) < 8:
                    st.error("Password must contain at least 8 characters.")
                elif password != confirm:
                    st.error("Passwords do not match.")
                elif signup(username, password):
                    st.success("Account created! Please select Login.")
                else:
                    st.error("This username already exists.")

            elif login(username, password):
                st.session_state.user = username
                st.session_state.messages = get_history(username)
                st.rerun()

            else:
                st.error("Invalid username or password.")

    st.stop()


# =========================================================
# SIDEBAR
# =========================================================

with st.sidebar:
    st.markdown("## 🎀 MOCHI AI")
    st.caption("Your Personal AI Assistant")
    st.divider()

    st.write(f"👤 **{st.session_state.user}**")

    if st.button("➕ New Chat", use_container_width=True):
        st.session_state.messages = []
        st.session_state.pdf_context = ""
        st.session_state.pdf_name = ""
        st.session_state.pending_question = ""
        st.rerun()

    st.divider()
    st.markdown("### ⚙️ Settings")

    models = get_models()

    if models:
        if st.session_state.model not in models:
            st.session_state.model = (
                DEFAULT_MODEL if DEFAULT_MODEL in models else models[0]
            )

        st.session_state.model = st.selectbox(
            "AI Model",
            models,
            index=models.index(st.session_state.model)
        )
    else:
        st.warning(
            "Cannot connect to Ollama. Make sure Ollama is running "
            "and a model is installed."
        )

    st.session_state.language = st.selectbox(
        "🌐 Response Language",
        ["English", "Tamil"]
    )

    st.divider()
    st.markdown("### 📂 Upload Documents")

    pdf_file = st.file_uploader(
        "Upload PDF",
        type=["pdf"],
        key="pdf_uploader"
    )

    if pdf_file and st.button("📖 Read PDF", use_container_width=True):
        try:
            extracted_text = read_pdf(pdf_file)

            if extracted_text:
                st.session_state.pdf_context = extracted_text
                st.session_state.pdf_name = pdf_file.name
                st.success("PDF loaded successfully!")
            else:
                st.warning(
                    "No selectable text found. This may be a scanned PDF."
                )
        except Exception as error:
            st.error(f"PDF error: {error}")

    if st.session_state.pdf_context:
        st.caption(f"📄 Ready: {st.session_state.pdf_name}")

    image_file = st.file_uploader(
        "Upload Image",
        type=["png", "jpg", "jpeg"],
        key="image_uploader"
    )

    if image_file:
        st.image(image_file, caption="Image ready for your question")

    st.divider()
    st.markdown("### 🎤 Voice Input")

    audio_file = st.audio_input("Record your question")

    if audio_file and st.button("Transcribe Voice"):
        with st.spinner("Mochi is listening..."):
            transcript = transcribe_audio(audio_file)

        if transcript:
            st.session_state.voice_text = transcript

    if st.session_state.voice_text:
        st.text_area(
            "Recognized question",
            value=st.session_state.voice_text,
            key="voice_preview"
        )

        if st.button("Ask Mochi with Voice"):
            st.session_state.pending_question = st.session_state.voice_text
            st.session_state.voice_text = ""
            st.rerun()

    st.divider()
    st.markdown("### 💾 Chat Options")

    if st.session_state.messages:
        download_text = "\n\n".join(
            f"{message['role'].upper()}: {message['content']}"
            for message in st.session_state.messages
        )

        st.download_button(
            "⬇️ Download Chat",
            download_text,
            file_name="mochi_chat.txt",
            mime="text/plain",
            use_container_width=True
        )

    if st.button("🗑️ Clear Chat", use_container_width=True):
        clear_history(st.session_state.user)
        st.session_state.messages = []
        st.session_state.pdf_context = ""
        st.session_state.pdf_name = ""
        st.rerun()

    st.divider()

    if st.button("🚪 Logout", use_container_width=True):
        st.session_state.user = None
        st.session_state.messages = []
        st.session_state.pdf_context = ""
        st.session_state.pdf_name = ""
        st.session_state.pending_question = ""
        st.session_state.voice_text = ""
        st.rerun()


# =========================================================
# MAIN CHAT INTERFACE
# =========================================================

st.markdown("""
<div class="mochi-header">
    <h1>🎀 MOCHI AI</h1>
    <p>Ask anything. Learn anything. Explore everything.</p>
</div>
""", unsafe_allow_html=True)

st.caption(
    f"✨ Welcome back, {st.session_state.user}! "
    "Let's explore something new today."
)


# =========================================================
# WELCOME FEATURE CARDS
# =========================================================

if not st.session_state.messages:
    st.markdown("""
    <div class="welcome">
        <h2>How can I help you today? ✨</h2>
        <p>I'm ready to answer your questions!</p>
    </div>
    """, unsafe_allow_html=True)

    col1, col2, col3 = st.columns(3)

    with col1:
        st.markdown("""
        <div class="feature-card">
            <h3>📚 Learn</h3>
            <p>Understand difficult topics in simple language.</p>
        </div>
        """, unsafe_allow_html=True)

    with col2:
        st.markdown("""
        <div class="feature-card">
            <h3>📄 PDF AI</h3>
            <p>Upload documents and ask questions.</p>
        </div>
        """, unsafe_allow_html=True)

    with col3:
        st.markdown("""
        <div class="feature-card">
            <h3>🖼️ Image AI</h3>
            <p>Upload images and understand their contents.</p>
        </div>
        """, unsafe_allow_html=True)


# =========================================================
# DISPLAY CHAT HISTORY
# =========================================================

for message in st.session_state.messages:
    avatar = "🎀" if message["role"] == "assistant" else "👤"

    with st.chat_message(message["role"], avatar=avatar):
        st.markdown(message["content"])


# =========================================================
# QUESTION INPUT
# =========================================================

question = st.chat_input("Message Mochi... ✨")

if st.session_state.pending_question:
    question = st.session_state.pending_question
    st.session_state.pending_question = ""


if question:
    with st.chat_message("user", avatar="👤"):
        st.markdown(question)

    # Save the user's message before creating the AI prompt.
    st.session_state.messages.append({
        "role": "user",
        "content": question
    })

    save_message(
        st.session_state.user,
        "user",
        question
    )

    image_data = image_file.getvalue() if image_file else None

    with st.chat_message("assistant", avatar="🎀"):
        with st.spinner("Mochi is thinking... 💭"):
            try:
                if image_data is not None and VISION_MODEL not in models:
                    raise RuntimeError(
                        "Image model 'llava' is not installed. "
                        "Run: ollama pull llava"
                    )

                answer = ask_mochi(
                    question,
                    image=image_data
                )

                st.markdown(answer)

                st.session_state.messages.append({
                    "role": "assistant",
                    "content": answer
                })

                save_message(
                    st.session_state.user,
                    "assistant",
                    answer
                )

            except Exception as error:
                st.error(
                    "Mochi could not generate a response. "
                    "Check Ollama and the selected model."
                )
                st.caption(str(error))


# =========================================================
# FOOTER
# =========================================================

st.markdown("---")
st.markdown(
    "<center><small>🎀 MOCHI AI | Powered by Python, "
    "Streamlit & Ollama | Made with creativity ✨</small></center>",
    unsafe_allow_html=True
)





















































































































































































































































































































































































































































































































































































































































































































































































































