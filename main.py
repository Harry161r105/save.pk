import os
import re
import json
import sqlite3
import tempfile
import traceback
from io import StringIO
from urllib.parse import urlparse

import bcrypt
import yt_dlp
from bs4 import BeautifulSoup
from flask import Flask, request, jsonify, render_template, session
from flask_cors import CORS

# ─────────────────────────────────────────────
#  App Setup
# ─────────────────────────────────────────────
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "savekaro-secret-2024-xK9#mP")
CORS(app)

DB_PATH = os.path.join(os.path.dirname(__file__), "users.db")

# ─────────────────────────────────────────────
#  Mobile User-Agent (bypasses bot detection)
# ─────────────────────────────────────────────
MOBILE_UA = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 16_6 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/16.6 Mobile/15E148 Safari/604.1"
)

BASE_YDL_OPTS = {
    "quiet": True,
    "no_warnings": True,
    "extract_flat": False,
    "nocheckcertificate": True,
    "ignoreerrors": False,
    "geo_bypass": True,
    "geo_bypass_country": "US",
    "age_limit": 99,
    "http_headers": {
        "User-Agent": MOBILE_UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate, br",
        "Connection": "keep-alive",
        "Upgrade-Insecure-Requests": "1",
    },
    # Retry & timeout settings to avoid transient bot-block errors
    "retries": 5,
    "fragment_retries": 5,
    "socket_timeout": 30,
    # Force the generic extractor fallback chain
    "extractor_args": {
        "youtube": {
            "player_client": ["android", "web"],
            "skip": ["dash", "hls"],
        }
    },
}


# ─────────────────────────────────────────────
#  Database helpers
# ─────────────────────────────────────────────
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id       INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT    NOT NULL,
                email    TEXT    NOT NULL UNIQUE,
                password TEXT    NOT NULL,
                created  DATETIME DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.commit()


init_db()


# ─────────────────────────────────────────────
#  Auth helpers
# ─────────────────────────────────────────────
def hash_password(plain: str) -> str:
    return bcrypt.hashpw(plain.encode(), bcrypt.gensalt()).decode()


def check_password(plain: str, hashed: str) -> bool:
    return bcrypt.checkpw(plain.encode(), hashed.encode())


# ─────────────────────────────────────────────
#  Routes – Pages
# ─────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html")


# ─────────────────────────────────────────────
#  Routes – Auth API
# ─────────────────────────────────────────────
@app.route("/api/signup", methods=["POST"])
def signup():
    data = request.get_json(force=True)
    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not username or not email or not password:
        return jsonify({"success": False, "message": "All fields are required."}), 400
    if len(password) < 6:
        return jsonify({"success": False, "message": "Password must be at least 6 characters."}), 400

    try:
        with get_db() as conn:
            conn.execute(
                "INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
                (username, email, hash_password(password)),
            )
            conn.commit()
        return jsonify({"success": True, "message": "Account created! Please log in."})
    except sqlite3.IntegrityError:
        return jsonify({"success": False, "message": "Email already registered."}), 409


@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json(force=True)
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    with get_db() as conn:
        row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()

    if not row or not check_password(password, row["password"]):
        return jsonify({"success": False, "message": "Invalid email or password."}), 401

    session["user_id"] = row["id"]
    session["username"] = row["username"]
    return jsonify({"success": True, "message": f"Welcome back, {row['username']}!", "username": row["username"]})


@app.route("/api/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"success": True})


@app.route("/api/check-email", methods=["POST"])
def check_email():
    data = request.get_json(force=True)
    email = (data.get("email") or "").strip().lower()
    with get_db() as conn:
        exists = conn.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone()
    return jsonify({"taken": bool(exists)})


@app.route("/api/me", methods=["GET"])
def me():
    if "user_id" in session:
        return jsonify({"loggedIn": True, "username": session.get("username")})
    return jsonify({"loggedIn": False})


# ─────────────────────────────────────────────
#  Routes – Public Video Download API
# ─────────────────────────────────────────────
@app.route("/api/fetch", methods=["POST"])
def fetch_video():
    """
    Accepts a public video URL and returns available download formats.
    Uses advanced yt-dlp options with mobile UA to bypass bot detection.
    """
    data = request.get_json(force=True)
    url = (data.get("url") or "").strip()

    if not url:
        return jsonify({"success": False, "message": "Please enter a valid URL."}), 400

    # Basic URL sanity check
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return jsonify({"success": False, "message": "Only http/https URLs are supported."}), 400

    ydl_opts = {
        **BASE_YDL_OPTS,
        "skip_download": True,
    }

    try:
        with yt_dlp.YoutubeDL(ydl_opts) as ydl:
            info = ydl.extract_info(url, download=False)

        if not info:
            return jsonify({"success": False, "message": "Could not extract video info. The video may be unavailable."}), 404

        # Handle playlists — return first entry only
        if info.get("_type") == "playlist":
            entries = info.get("entries") or []
            if not entries:
                return jsonify({"success": False, "message": "Playlist is empty."}), 404
            info = entries[0]

        formats = _build_format_list(info)
        thumbnail = info.get("thumbnail") or ""
        title = info.get("title") or "Untitled Video"
        duration = _format_duration(info.get("duration"))
        uploader = info.get("uploader") or info.get("channel") or "Unknown"

        return jsonify({
            "success": True,
            "title": title,
            "thumbnail": thumbnail,
            "duration": duration,
            "uploader": uploader,
            "formats": formats,
        })

    except yt_dlp.utils.DownloadError as e:
        msg = str(e)
        # Translate common yt-dlp errors into user-friendly messages
        if "private video" in msg.lower():
            friendly = (
                "This video is private. Use the Private Downloader tab — "
                "open the video page in your browser, copy the page source "
                "(Ctrl+U on PC or view-source: on mobile), and paste it below."
            )
        elif "sign in" in msg.lower() or "login" in msg.lower():
            friendly = "This platform requires login. Try the Private Downloader tab with the page source method."
        elif "not available" in msg.lower():
            friendly = "This video is not available in your region or has been removed."
        elif "unsupported url" in msg.lower():
            friendly = "This URL is not supported. Please try a direct link to a video page."
        else:
            friendly = f"Could not download: {msg}"
        return jsonify({"success": False, "message": friendly}), 422

    except Exception:
        traceback.print_exc()
        return jsonify({"success": False, "message": "An unexpected server error occurred."}), 500


# ─────────────────────────────────────────────
#  Routes – Private Video (HTML Source) API
# ─────────────────────────────────────────────
@app.route("/api/fetch-private-html", methods=["POST"])
def fetch_private_html():
    """
    Accepts raw HTML source of a video page (no cookies required).
    Strategy:
      1. Try yt-dlp's generic extractor against the raw HTML string.
      2. Fall back to BeautifulSoup regex scanning for direct media URLs.
    """
    data = request.get_json(force=True)
    html_source = (data.get("html") or "").strip()
    page_url = (data.get("url") or "about:blank").strip()  # optional hint

    if not html_source:
        return jsonify({"success": False, "message": "Please paste the HTML source of the video page."}), 400

    if len(html_source) < 200:
        return jsonify({"success": False, "message": "The pasted HTML seems too short. Make sure you copied the full page source."}), 400

    # ── Strategy 1: write HTML to temp file and feed to yt-dlp ──────────
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".html", delete=False, encoding="utf-8"
        ) as tmp:
            tmp.write(html_source)
            tmp_path = tmp.name

        file_url = f"file://{tmp_path}"
        ydl_opts = {
            **BASE_YDL_OPTS,
            "skip_download": True,
            # Provide the original page URL as referer so the generic extractor
            # can resolve relative paths correctly
            "http_headers": {
                **BASE_YDL_OPTS["http_headers"],
                "Referer": page_url if page_url != "about:blank" else "",
            },
        }

        info = None
        try:
            with yt_dlp.YoutubeDL(ydl_opts) as ydl:
                info = ydl.extract_info(file_url, download=False)
        except Exception:
            pass  # fall through to Strategy 2
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

        if info and info.get("formats"):
            formats = _build_format_list(info)
            return jsonify({
                "success": True,
                "method": "yt-dlp (HTML file)",
                "title": info.get("title") or "Video from HTML Source",
                "thumbnail": info.get("thumbnail") or "",
                "duration": _format_duration(info.get("duration")),
                "uploader": info.get("uploader") or "Unknown",
                "formats": formats,
            })
    except Exception:
        traceback.print_exc()

    # ── Strategy 2: BeautifulSoup + regex scan ───────────────────────────
    try:
        results = _scrape_media_from_html(html_source, page_url)
        if results:
            return jsonify({
                "success": True,
                "method": "HTML source scan",
                "title": results.get("title") or "Video from HTML Source",
                "thumbnail": results.get("thumbnail") or "",
                "duration": "",
                "uploader": "",
                "formats": results["formats"],
            })
    except Exception:
        traceback.print_exc()

    return jsonify({
        "success": False,
        "message": (
            "No downloadable video found in the pasted HTML. "
            "Make sure you copied the complete page source (Ctrl+U on PC) "
            "of the video page — not just a portion of it."
        ),
    }), 404


# ─────────────────────────────────────────────
#  Internal helpers
# ─────────────────────────────────────────────
def _build_format_list(info: dict) -> list:
    """Return a clean, sorted list of download formats from yt-dlp info dict."""
    raw_formats = info.get("formats") or []
    seen = set()
    result = []

    # Prefer formats with both video + audio; fall back to video-only or audio-only
    def _sort_key(f):
        has_v = bool(f.get("vcodec") and f.get("vcodec") != "none")
        has_a = bool(f.get("acodec") and f.get("acodec") != "none")
        height = f.get("height") or 0
        tbr = f.get("tbr") or 0
        return (has_v and has_a, has_v, height, tbr)

    for fmt in sorted(raw_formats, key=_sort_key, reverse=True):
        url = fmt.get("url")
        if not url:
            continue

        ext = fmt.get("ext") or "mp4"
        height = fmt.get("height")
        vcodec = fmt.get("vcodec") or "none"
        acodec = fmt.get("acodec") or "none"
        tbr = fmt.get("tbr")
        filesize = fmt.get("filesize") or fmt.get("filesize_approx")

        # Build a human-readable label
        if height:
            label = f"{height}p"
        elif tbr:
            label = f"{int(tbr)}kbps"
        else:
            label = ext.upper()

        if vcodec == "none" and acodec != "none":
            label += " (Audio only)"
        elif acodec == "none" and vcodec != "none":
            label += " (Video only)"

        # Deduplicate by (label, ext)
        key = (label, ext)
        if key in seen:
            continue
        seen.add(key)

        result.append({
            "label": label,
            "ext": ext,
            "url": url,
            "filesize": _human_size(filesize),
            "format_id": fmt.get("format_id") or "",
        })

        if len(result) >= 12:
            break

    # If yt-dlp returned a single direct URL (no formats array)
    if not result:
        direct_url = info.get("url")
        if direct_url:
            result.append({
                "label": "Best Quality",
                "ext": info.get("ext") or "mp4",
                "url": direct_url,
                "filesize": "",
                "format_id": "best",
            })

    return result


def _scrape_media_from_html(html: str, base_url: str = "") -> dict | None:
    """
    Fallback HTML scraper when yt-dlp cannot parse the page.
    Looks for <video>, <source>, og:video meta tags, and common JSON-LD patterns.
    """
    soup = BeautifulSoup(html, "lxml")

    # Page title
    title = ""
    og_title = soup.find("meta", property="og:title")
    if og_title:
        title = og_title.get("content", "")
    if not title:
        t = soup.find("title")
        title = t.get_text(strip=True) if t else ""

    # Thumbnail
    thumbnail = ""
    og_img = soup.find("meta", property="og:image")
    if og_img:
        thumbnail = og_img.get("content", "")

    formats = []

    # 1) <video src="...">
    for vid in soup.find_all("video"):
        src = vid.get("src") or vid.get("data-src")
        if src and _is_media_url(src):
            formats.append(_make_format(src, "video tag"))

    # 2) <source src="..."> inside <video>
    for src_tag in soup.find_all("source"):
        src = src_tag.get("src") or src_tag.get("data-src")
        if src and _is_media_url(src):
            label = src_tag.get("label") or src_tag.get("size") or "Source"
            formats.append(_make_format(src, label))

    # 3) og:video meta
    for meta in soup.find_all("meta"):
        prop = meta.get("property") or meta.get("name") or ""
        if "video" in prop.lower():
            content = meta.get("content") or ""
            if content and _is_media_url(content):
                formats.append(_make_format(content, "og:video"))

    # 4) Regex scan for .mp4 / .m3u8 / .webm URLs in raw HTML
    url_pattern = re.compile(
        r'https?://[^\s\'"<>]+\.(?:mp4|webm|m3u8|ogg|flv|mkv)[^\s\'"<>]*',
        re.IGNORECASE,
    )
    for match in url_pattern.findall(html):
        if _is_media_url(match):
            formats.append(_make_format(match, _guess_quality(match)))

    # 5) JSON-LD blocks
    for script in soup.find_all("script", type="application/ld+json"):
        try:
            ld = json.loads(script.string or "")
            _extract_ld_urls(ld, formats)
        except (json.JSONDecodeError, TypeError):
            pass

    # 6) inline JS variable scan  (e.g.  videoUrl: "https://...")
    js_pattern = re.compile(
        r'(?:video[Uu]rl|src|source|streamUrl|mp4|hlsUrl|playbackUrl)'
        r'\s*[=:]\s*["\']'
        r'(https?://[^"\']+\.(?:mp4|m3u8|webm|flv|ogg)[^"\']*)',
        re.IGNORECASE,
    )
    for match in js_pattern.findall(html):
        formats.append(_make_format(match, "JS variable"))

    # Deduplicate by URL
    seen_urls: set[str] = set()
    unique = []
    for f in formats:
        u = f["url"]
        if u not in seen_urls:
            seen_urls.add(u)
            unique.append(f)

    if not unique:
        return None

    return {"title": title, "thumbnail": thumbnail, "formats": unique[:12]}


def _extract_ld_urls(obj, formats: list):
    """Recursively search JSON-LD for contentUrl / embedUrl."""
    if isinstance(obj, dict):
        for key in ("contentUrl", "embedUrl", "url", "contentURL"):
            val = obj.get(key)
            if val and isinstance(val, str) and _is_media_url(val):
                formats.append(_make_format(val, f"JSON-LD {key}"))
        for v in obj.values():
            _extract_ld_urls(v, formats)
    elif isinstance(obj, list):
        for item in obj:
            _extract_ld_urls(item, formats)


def _is_media_url(url: str) -> bool:
    MEDIA_EXTS = (".mp4", ".webm", ".m3u8", ".ogg", ".flv", ".mkv", ".mov", ".ts")
    url_lower = url.lower().split("?")[0]
    return any(url_lower.endswith(ext) for ext in MEDIA_EXTS) or "video" in url_lower


def _make_format(url: str, label: str) -> dict:
    ext = url.split("?")[0].rsplit(".", 1)[-1].lower() if "." in url else "mp4"
    if ext not in ("mp4", "webm", "m3u8", "ogg", "flv", "mkv", "mov", "ts"):
        ext = "mp4"
    return {"label": label, "ext": ext, "url": url, "filesize": "", "format_id": ""}


def _guess_quality(url: str) -> str:
    for q in ("1080", "720", "480", "360", "240"):
        if q in url:
            return f"{q}p"
    return "MP4"


def _format_duration(seconds) -> str:
    if not seconds:
        return ""
    try:
        s = int(seconds)
        h, rem = divmod(s, 3600)
        m, sec = divmod(rem, 60)
        return f"{h}:{m:02}:{sec:02}" if h else f"{m}:{sec:02}"
    except (TypeError, ValueError):
        return ""


def _human_size(size_bytes) -> str:
    if not size_bytes:
        return ""
    try:
        b = int(size_bytes)
        for unit in ("B", "KB", "MB", "GB"):
            if b < 1024:
                return f"{b:.1f} {unit}"
            b /= 1024
        return f"{b:.1f} TB"
    except (TypeError, ValueError):
        return ""


# ─────────────────────────────────────────────
#  Run
# ─────────────────────────────────────────────
if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
