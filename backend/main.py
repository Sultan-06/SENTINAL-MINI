import base64
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from io import BytesIO
import ipaddress
import json
from pathlib import Path
import re
import socket
import ssl
import threading
from typing import Literal
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

import cv2
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
import numpy as np
from PIL import ExifTags, Image, ImageOps
from pydantic import BaseModel, Field, field_validator
import torch
from transformers import AutoImageProcessor, AutoModelForImageClassification, pipeline

BASE_DIR = Path(__file__).resolve().parent
LOCAL_MODEL_DIR = BASE_DIR / "smishing_model"
URLBERT_MODEL_ID = "CrabInHoney/urlbert-tiny-v4-phishing-classifier"
IMAGE_MODEL_ID = "bendavidsteel/openfake-swinv2-base"
MAX_IMAGE_BYTES = 10 * 1024 * 1024
LIVE_CHECK_TIMEOUT_SECONDS = 2.0
OPENPHISH_FEED_URL = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
OPENPHISH_TIMEOUT_SECONDS = 3.0
PHISHING_DB_FEED_URL = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt"
PHISHING_DB_TIMEOUT_SECONDS = 6.0
HTML_PEEK_TIMEOUT_SECONDS = 2.0
HTML_PEEK_MAX_BYTES = 16384

RISKY_TLDS = {
    ".xyz",
    ".top",
    ".site",
    ".vip",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".ru",
    ".click",
    ".work",
    ".sbs",
    ".cc",
    ".cn",
    ".id",
    ".my.id",
    ".web.id",
    ".one",
    ".shop",
}

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "rb.gy",
    "shorturl.at",
    "is.gd",
}

FREE_HOSTING_SUBDOMAIN_ROOTS = {
    "weebly.com",
    "wixsite.com",
    "blogspot.com",
    "wordpress.com",
    "sites.google.com",
    "netlify.app",
    "vercel.app",
    "pages.dev",
    "web.app",
    "firebaseapp.com",
    "square.site",
    "godaddysites.com",
    "duckdns.org",
    "000webhostapp.com",
    "myfreesites.net",
    "github.io",
    "notion.site",
    "canva.site",
    "carrd.co",
}

DEV_STATIC_HOSTING_ROOTS = {
    "github.io",
    "netlify.app",
    "vercel.app",
    "pages.dev",
    "web.app",
    "firebaseapp.com",
}

# Shared multi-tenant hosts where bare hostname matching from OpenPhish would cause false positives.
SHARED_PATH_ONLY_HOSTS = SHORTENER_DOMAINS | {
    "sites.google.com",
    "docs.google.com",
    "drive.google.com",
    "forms.gle",
    "linktr.ee",
    "carrd.co",
    "notion.site",
    "canva.site",
    "storage.googleapis.com",
    "firebasestorage.googleapis.com",
    "github.com",
    "gitlab.com",
    "dropbox.com",
    "onedrive.live.com",
}

SCAM_LURE_PATTERN = re.compile(
    r"(?:top-?up|free-?fire|diamonds|robux|vbucks|mod-?apk|redeem|giveaway|airdrop|cashback|reward|challan|parivahan|fastag|aadhaar|(?<![a-z])(?:apk|claim|yono|bgmi|pubg|ekyc)(?![a-z]))",
    re.IGNORECASE,
)

OFFICIAL_BRAND_DOMAINS: dict[str, set[str]] = {
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "sbi.bank.in", "sbicard.com"},
    "hdfc": {"hdfcbank.com", "hdfc.com", "hdfcbank.net", "hdfc.bank.in", "hdfcbank.bank.in"},
    "icici": {"icicibank.com", "icici.com", "icici.bank.in", "icicibank.bank.in"},
    "paypal": {"paypal.com", "paypal.me"},
    "netflix": {"netflix.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazon.ca"},
    "google": {"google.com", "google.co.in", "googleapis.com", "googleusercontent.com", "gmail.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "microsoftonline.com", "outlook.com"},
    "apple": {"apple.com", "icloud.com"},
    "garena": {"garena.com", "ff.garena.com"},
    "bgmi": {"battlegroundsmobileindia.com", "krafton.com"},
    "freefire": {"garena.com", "ff.garena.com"},
    "pubg": {"pubg.com", "pubgmobile.com", "krafton.com"},
    "roblox": {"roblox.com"},
    "valorant": {"playvalorant.com", "riotgames.com"},
    "whatsapp": {"whatsapp.com", "wa.me"},
    "telegram": {"telegram.org", "t.me"},
    "spotify": {"spotify.com"},
    "chatgpt": {"chatgpt.com", "openai.com"},
}

COMBO_BRAND_TOKENS = (
    "garena",
    "bgmi",
    "freefire",
    "ffbeta",
    "fftools",
    "ffbgmi",
    "pubg",
    "roblox",
    "valorant",
    "naruto",
    "whatsapp",
    "telegram",
    "spotify",
    "chatgpt",
)

COMBO_LURE_PATTERN = re.compile(
    r"(?:tools|beta|panel|hack|cheat|topup|tournament|claim|reward|verify|offer|license|(?<![a-z])(?:pro|mod|key)|(?:pro|mod|key)(?![a-z]))",
    re.IGNORECASE,
)

PHISHING_KEYWORDS = ("kyc", "verify", "login", "update", "secure", "banking")

TWO_PART_PUBLIC_SUFFIXES = {
    "bank.in",
    "fin.in",
    "co.in",
    "org.in",
    "net.in",
    "gov.in",
    "ac.in",
    "nic.in",
    "co.uk",
    "org.uk",
    "gov.uk",
    "ac.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.jp",
    "com.br",
    "co.za",
}

# Ordered (compiled regex, plain-English red-flag explanation) rules.
RED_FLAG_RULES: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"(?:https?://|www\.|\b(?:bit\.ly|tinyurl\.com|t\.co|rb\.gy|is\.gd|ow\.ly|cutt\.ly|shorturl\.at)\b|[a-z0-9-]+\.(?:xyz|top|tk|ml|ga|cf|gq|click|link|buzz|work)(?:/|\b))",
            re.IGNORECASE,
        ),
        "Contains an external or shortened web link that may lead to a phishing site.",
    ),
    (
        re.compile(
            r"\b(?:urgent(?:ly)?|immediately|act\s+now|right\s+away|final\s+(?:notice|warning)|last\s+(?:chance|warning)|within\s+\d+\s*(?:hours?|hrs?)|before\s+midnight|account\s+(?:will\s+be\s+|has\s+been\s+|is\s+)?(?:blocked|suspended|deactivated|frozen|closed|locked|restricted)|(?:kyc|account)\s+(?:has\s+)?expired|blocked|suspended|deactivated|frozen|legal\s+action)\b",
            re.IGNORECASE,
        ),
        "Uses urgency or account-suspension pressure to rush you into acting.",
    ),
    (
        re.compile(
            r"\b(?:kyc|re-?kyc|pan(?:\s+card)?|aadhaar|aadhar|upi\s*pin|mpin|atm\s*pin|cvv|card\s*number|bank\s*details)\b|(?<!not\s)(?<!never\s)(?<!don't\s)\b(?:share|send|submit|enter|provide|verify|confirm)\s+(?:your\s+)?(?:otp|pin|password|passcode)\b",
            re.IGNORECASE,
        ),
        "Requests sensitive details such as KYC, PAN, Aadhaar, UPI PIN, CVV, or OTP sharing.",
    ),
    (
        re.compile(
            r"\b(?:lottery|lucky\s*draw|jackpot|prize|congratulations|you(?:'ve|\s+have)?\s+won|won\s+(?:rs\.?|inr|₹|\$)|cashback|bonus|free\s*gift|claim\s+(?:your\s+)?(?:reward|prize|cashback|bonus)|part[- ]?time\s+job|work\s+from\s+home|daily\s+(?:income|earning|payout)|earn\s+(?:rs\.?|inr|₹|\$)?\s*\d+|processing\s+fee|registration\s+fee)\b",
            re.IGNORECASE,
        ),
        "Promises unexpected lottery winnings, cashback rewards, or easy part-time job income.",
    ),
]

DEFAULT_SAFE_REASON = (
    "No suspicious links, urgent account-suspension threats, KYC/PIN requests, or prize/job lures were detected."
)
DEFAULT_SCAM_REASON = (
    "The AI model detected phrasing patterns commonly seen in scam messages, even without standard trigger keywords."
)

SAFE_OTP_WARNING_CLAUSE = re.compile(
    r"\b(?:do\s+not|don't|never)\s+(?:share|forward|disclose|give|tell)\s+(?:this\s+|your\s+|the\s+)?(?:otp|one\s+time\s+password|verification\s+code|code|pin)\b[^.!\n]*",
    re.IGNORECASE,
)

SAFE_DELIVERY_OTP_CLAUSE = re.compile(
    r"\bshare\s+(?:this\s+|the\s+|your\s+)?(?:otp|pin|code)\b[^.!\n]{0,60}\b(?:delivery\s+(?:agent|partner|executive|boy|person)|courier\s+(?:agent|partner)|time\s+of\s+handover|at\s+(?:your\s+)?doorstep|upon\s+delivery)\b",
    re.IGNORECASE,
)

URL_PRESENCE_PATTERN = re.compile(r"(?:https?://|www\.)", re.IGNORECASE)
DELIVERY_PAYMENT_OR_CALLBACK_PATTERN = re.compile(
    r"(?:\b(?:pay|payment|fee|charges?|upi|customs|penalty|reply|forward|send\s+(?:money|rs\.?|inr|₹|\$)|call\s+(?:back|now|this|\+?\d))\b)",
    re.IGNORECASE,
)

OTP_THEFT_PATTERNS = (
    re.compile(
        r"\b(?:forward|send|share|tell|give)\b.{0,40}\b(?:otp|code|pin|password|passcode)\b",
        re.IGNORECASE | re.DOTALL,
    ),
    re.compile(
        r"\baccidentally\b.{0,50}\b(?:otp|code|pin|phone\s*number|your\s*number)\b",
        re.IGNORECASE | re.DOTALL,
    ),
)

FAMILY_PHONE_PRETEXT_PATTERN = re.compile(
    r"\b(?:dropped\s+my\s+phone|broken\s+phone|broke\s+my\s+phone|lost\s+my\s+phone|friend'?s\s+(?:number|phone)|new\s+number|temporary\s+number|don'?t\s+call|mic\s+is\s+broken|can'?t\s+take\s+calls|cannot\s+take\s+calls)\b",
    re.IGNORECASE,
)
FAMILY_PAYMENT_PATTERN = re.compile(
    r"(?:\b(?:transfer|send\s+money|send\s+(?:rs\.?|inr|₹|\$)|upi|urgent\s+payment|pay\b|need\s+money|rs\.?|inr)\b|₹|\$)",
    re.IGNORECASE,
)

BOSS_AUTHORITY_PRETEXT_PATTERN = re.compile(
    r"\b(?:manager|boss|ceo|director|hr|stuck\s+in\s+(?:a\s+)?meeting|client\s+meeting|can'?t\s+take\s+calls|cannot\s+take\s+calls)\b",
    re.IGNORECASE,
)
BOSS_GIFTCARD_PATTERN = re.compile(
    r"\b(?:gift\s*cards?|amazon\s+(?:gift\s+)?cards?|itunes(?:\s+cards?)?|google\s+play\s+(?:gift\s+)?cards?|reimburse|send\s+me\s+the\s+codes|text\s+me\s+the\s+codes)\b",
    re.IGNORECASE,
)

PIG_BUTCHERING_HOOK_PATTERN = re.compile(
    r"\b(?:wrong\s+number|accidentally\s+texted|seem\s+friendly|still\s+on\s+for\s+dinner)\b",
    re.IGNORECASE,
)
CRYPTO_INVESTMENT_PATTERN = re.compile(
    r"\b(?:usdt|crypto(?:currency)?|bitcoin|btc|trading\s+signals|side\s+income|daily\s+profit|passive\s+income|investment\s+group|whatsapp\s+group)\b",
    re.IGNORECASE,
)
UNSOLICITED_PITCH_PATTERN = re.compile(
    r"(?:\b(?:trading\s+signals|guaranteed\s+profit)\b|\bearn\s+(?:rs\.?|inr|₹|\$)?\s*[\d,]+\s*(?:daily|per\s+day|a\s+day)\b)",
    re.IGNORECASE,
)
UNSOLICITED_CHANNEL_PATTERN = re.compile(
    r"\b(?:usdt|crypto(?:currency)?|bitcoin|btc|part[- ]?time\s+tasks?)\b",
    re.IGNORECASE,
)


class DetectSmishingRequest(BaseModel):
    text: str = Field(..., min_length=1, description="SMS, WhatsApp, or email message text to analyze")

    @field_validator("text")
    @classmethod
    def validate_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Message text cannot be empty.")
        return cleaned


class DetectSmishingResponse(BaseModel):
    verdict: Literal["SCAM", "SAFE"]
    risk_level: Literal["HIGH", "MEDIUM", "LOW"]
    confidence: float
    scam_probability: float
    model_probability: float
    reasons: list[str]


class DetectUrlRequest(BaseModel):
    url: str


class UrlChecksResult(BaseModel):
    is_https: bool
    domain: str
    domain_age_days: int | None
    ssl_valid: bool | None
    dns_resolves: bool
    has_ip_address: bool
    is_shortened: bool
    is_free_hosting_subdomain: bool
    url_length: int


class DetectUrlResponse(BaseModel):
    verdict: Literal["PHISHING", "SAFE"]
    risk_level: Literal["HIGH", "MEDIUM", "LOW"]
    confidence: float
    phishing_probability: float
    model_probability: float
    analyzed_url: str
    checks: UrlChecksResult
    reasons: list[str]


class ExifSummary(BaseModel):
    has_exif: bool
    camera: str | None
    software: str | None
    ai_signature_found: str | None


class DetectImageResponse(BaseModel):
    verdict: Literal["AI-GENERATED / DEEPFAKE", "PARTIALLY AI-EDITED", "SUSPICIOUS", "AUTHENTIC"]
    risk_level: Literal["HIGH", "MEDIUM", "LOW"]
    confidence: float
    class_scores: dict[str, float]
    region_scores: dict[str, float] | None = None
    exif_summary: ExifSummary
    ela_score: float
    ela_heatmap_base64: str
    reasons: list[str]


AI_GENERATOR_SIGNATURE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"stable\s*diffusion", re.IGNORECASE), "Stable Diffusion"),
    (re.compile(r"midjourney", re.IGNORECASE), "Midjourney"),
    (re.compile(r"dall[\s\-·]*e", re.IGNORECASE), "DALL-E"),
    (re.compile(r"adobe\s*firefly|\bfirefly\b", re.IGNORECASE), "Adobe Firefly"),
    (re.compile(r"comfyui", re.IGNORECASE), "ComfyUI"),
    (re.compile(r"automatic1111|a1111", re.IGNORECASE), "Automatic1111"),
    (re.compile(r"\bflux(?:\.\d|\s*(?:dev|pro|schnell|model))?\b", re.IGNORECASE), "Flux"),
]

PARTIAL_AI_RAW_MARKERS: list[tuple[bytes, str]] = [
    (b"compositewithtrainedalgorithmicmedia", "compositeWithTrainedAlgorithmicMedia"),
    (b"generative fill", "Generative Fill"),
    (b"magic editor", "Magic Editor"),
    (b"galaxy ai", "Galaxy AI"),
    (b"ai_edited", "ai_edited"),
]

FULL_AI_RAW_LONG_MARKERS: list[tuple[re.Pattern[bytes], str]] = [
    (re.compile(rb"(?<!compositewith)trainedalgorithmicmedia"), "trainedAlgorithmicMedia"),
    (re.compile(rb"made with google ai"), "Made with Google AI"),
    (re.compile(rb"adobe firefly"), "Adobe Firefly"),
    (re.compile(rb"midjourney"), "Midjourney"),
    (re.compile(rb"stable diffusion"), "Stable Diffusion"),
    (re.compile(rb"dall-e"), "DALL-E"),
    (re.compile(rb"comfyui"), "ComfyUI"),
]

FULL_AI_RAW_SHORT_ASCII_MARKERS: list[tuple[re.Pattern[bytes], str]] = [
    (re.compile(rb"(?<![a-z0-9])c2pa(?![a-z0-9])"), "c2pa"),
    (re.compile(rb"(?<![a-z0-9])flux(?![a-z0-9])"), "Flux"),
]

EDITOR_SOFTWARE_PATTERN = re.compile(r"(photoshop|gimp|canva)", re.IGNORECASE)
MIN_PATCH_SCAN_DIM = 320
PATCH_CROP_RATIO = 0.55


def _load_image_classifier():
    image_processor = AutoImageProcessor.from_pretrained(IMAGE_MODEL_ID)
    image_model = AutoModelForImageClassification.from_pretrained(IMAGE_MODEL_ID).eval()
    image_model.to("cpu")
    return image_processor, image_model


def _inspect_image_metadata(pil_image: Image.Image) -> tuple[ExifSummary, bool, str | None, str | None]:
    """Inspect JPEG EXIF tags and PNG text chunks for camera provenance and AI/editor signatures."""
    raw_exif_entries: dict[str, str] = {}
    exif_obj = pil_image.getexif()
    if exif_obj:
        for tag_id, val in exif_obj.items():
            tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
            raw_exif_entries[str(tag_name)] = str(val).strip()
        try:
            exif_ifd_tag = getattr(ExifTags.IFD, "Exif", 0x8769)
            sub_ifd = exif_obj.get_ifd(exif_ifd_tag)
            for tag_id, val in sub_ifd.items():
                tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                raw_exif_entries[str(tag_name)] = str(val).strip()
        except Exception:
            pass

    png_text_entries: dict[str, str] = {}
    for key, val in (pil_image.info or {}).items():
        if key.lower() in {"icc_profile", "exif", "photoshop"}:
            continue
        if isinstance(val, (str, bytes)):
            decoded = val.decode("utf-8", errors="ignore") if isinstance(val, bytes) else val
            decoded = decoded.strip()
            if decoded:
                png_text_entries[str(key)] = decoded

    make = raw_exif_entries.get("Make", "").strip()
    model_name = raw_exif_entries.get("Model", "").strip()
    datetime_original = raw_exif_entries.get("DateTimeOriginal", "").strip() or None
    software = (
        raw_exif_entries.get("Software")
        or png_text_entries.get("Software")
        or png_text_entries.get("software")
        or ""
    ).strip() or None

    camera: str | None = None
    if make and model_name:
        camera = model_name if model_name.lower().startswith(make.lower()) else f"{make} {model_name}"
    elif model_name or make:
        camera = model_name or make

    # Search all metadata values for AI generator signatures and PNG generation chunks.
    ai_signature_found: str | None = None
    metadata_blobs = list(raw_exif_entries.values()) + list(png_text_entries.values())
    for blob in metadata_blobs:
        for pattern, label in AI_GENERATOR_SIGNATURE_PATTERNS:
            if pattern.search(blob):
                ai_signature_found = label
                break
        if ai_signature_found:
            break

    if ai_signature_found is None:
        for info_key, info_val in png_text_entries.items():
            key_lower = info_key.lower()
            if key_lower == "parameters" and info_val:
                ai_signature_found = "parameters (AI generation metadata)"
                break
            if key_lower == "prompt" and "class_type" in info_val.lower():
                ai_signature_found = "ComfyUI (prompt)"
                break

    editor_match: str | None = None
    for text_val in ([software] if software else []) + metadata_blobs:
        match = EDITOR_SOFTWARE_PATTERN.search(text_val)
        if match:
            editor_match = match.group(1)
            break

    has_exif = bool(raw_exif_entries or camera or software or datetime_original or ai_signature_found or editor_match)
    has_hardware_camera = bool(make and model_name)

    return (
        ExifSummary(
            has_exif=has_exif,
            camera=camera,
            software=software,
            ai_signature_found=ai_signature_found,
        ),
        has_hardware_camera,
        datetime_original,
        editor_match,
    )


def _scan_raw_provenance_markers(raw_bytes: bytes) -> tuple[str | None, str | None]:
    """Scan raw image bytes for XMP/C2PA/IPTC partial-edit and full-AI provenance markers."""
    lowered = raw_bytes.lower()

    partial_tag: str | None = None
    for marker_bytes, label in PARTIAL_AI_RAW_MARKERS:
        if marker_bytes in lowered:
            partial_tag = label
            break

    full_tag: str | None = None
    for pattern, label in FULL_AI_RAW_LONG_MARKERS:
        if pattern.search(lowered):
            full_tag = label
            break

    if full_tag is None:
        ascii_runs = b" ".join(re.findall(rb"[\x20-\x7e]{6,}", lowered))
        if ascii_runs:
            for pattern, label in FULL_AI_RAW_SHORT_ASCII_MARKERS:
                if pattern.search(ascii_runs):
                    full_tag = label
                    break

    return partial_tag, full_tag


def _build_region_crops(image: Image.Image) -> list[tuple[str, Image.Image]]:
    """Build 5 overlapping ~55% crops: Top-Left, Top-Right, Bottom-Left, Bottom-Right, Center."""
    width, height = image.size
    crop_w = max(1, int(round(width * PATCH_CROP_RATIO)))
    crop_h = max(1, int(round(height * PATCH_CROP_RATIO)))
    center_x = (width - crop_w) // 2
    center_y = (height - crop_h) // 2

    boxes: list[tuple[str, tuple[int, int, int, int]]] = [
        ("Top-Left", (0, 0, crop_w, crop_h)),
        ("Top-Right", (width - crop_w, 0, width, crop_h)),
        ("Bottom-Left", (0, height - crop_h, crop_w, height)),
        ("Bottom-Right", (width - crop_w, height - crop_h, width, height)),
        ("Center", (center_x, center_y, center_x + crop_w, center_y + crop_h)),
    ]
    return [(name, image.crop(box)) for name, box in boxes]


def _compute_ela_analysis(rgb_image: Image.Image) -> tuple[float, str]:
    """Perform JPEG Q90 Error Level Analysis (ELA) and return (ela_score, base64_png_heatmap)."""
    jpeg_buffer = BytesIO()
    rgb_image.save(jpeg_buffer, format="JPEG", quality=90)
    jpeg_buffer.seek(0)
    recompressed = Image.open(jpeg_buffer).convert("RGB")

    orig_np = np.asarray(rgb_image, dtype=np.int16)
    recomp_np = np.asarray(recompressed, dtype=np.int16)
    diff_np = np.abs(orig_np - recomp_np).astype(np.float32)

    pixel_err = np.mean(diff_np, axis=2)
    mean_err = float(np.mean(pixel_err))
    p95_err = float(np.percentile(pixel_err, 95))

    if p95_err < 1.5:
        raw_ela = 0.0
    else:
        disparity = max(0.0, p95_err - mean_err)
        ratio = p95_err / (mean_err + 0.1)
        raw_ela = (max(0.0, ratio - 2.3) * 32.0) + (max(0.0, disparity - 2.5) * 2.5)

    ela_score = round(min(max(raw_ela, 0.0), 100.0), 2)

    # Scale pixel differences for clear visual inspection and cap visualization dimensions.
    gray_max = np.max(diff_np, axis=2)
    max_diff = float(np.max(gray_max))
    scale = min(255.0 / max(max_diff, 1.0), 25.0)
    scaled_gray = np.clip(gray_max * scale, 0, 255).astype(np.uint8)

    height, width = scaled_gray.shape
    max_dim = max(height, width)
    if max_dim > 1024:
        resize_ratio = 1024.0 / max_dim
        scaled_gray = cv2.resize(
            scaled_gray,
            (max(1, int(width * resize_ratio)), max(1, int(height * resize_ratio))),
            interpolation=cv2.INTER_AREA,
        )

    heatmap_bgr = cv2.applyColorMap(scaled_gray, cv2.COLORMAP_INFERNO)
    ok, encoded_png = cv2.imencode(".png", heatmap_bgr)
    if not ok:
        raise RuntimeError("Failed to encode ELA heatmap PNG.")
    ela_heatmap_base64 = base64.b64encode(encoded_png.tobytes()).decode("ascii")
    return ela_score, ela_heatmap_base64


def _resolve_model_path() -> str:
    """Resolve ./smishing_model whether started from backend/ or project root."""
    cwd_model = Path("./smishing_model")
    if cwd_model.is_dir():
        return "./smishing_model"
    if LOCAL_MODEL_DIR.is_dir():
        return str(LOCAL_MODEL_DIR)
    raise RuntimeError(f"Smishing model directory not found at '{LOCAL_MODEL_DIR}'.")


def _load_classifier():
    model_path = _resolve_model_path()
    return pipeline(
        "text-classification",
        model=model_path,
        tokenizer=model_path,
        top_k=None,
        truncation=True,
        max_length=128,
    )


def _load_url_classifier():
    return pipeline(
        "text-classification",
        model=URLBERT_MODEL_ID,
        tokenizer=URLBERT_MODEL_ID,
        top_k=None,
        truncation=True,
        max_length=128,
    )


def _load_openphish_feed() -> set[str]:
    """Fetch OpenPhish public feed at startup; safely return empty set if offline or timed out."""
    entries: set[str] = set()
    try:
        req = Request(
            OPENPHISH_FEED_URL,
            headers={"User-Agent": "Sentinel-AI/1.0"},
        )
        with urlopen(req, timeout=OPENPHISH_TIMEOUT_SECONDS) as response:
            if response.status != 200:
                return entries
            raw_text = response.read().decode("utf-8", errors="ignore")

        for line in raw_text.splitlines():
            candidate = line.strip()
            if not candidate or candidate.startswith("#"):
                continue
            try:
                parsed = urlparse(candidate if "://" in candidate else f"http://{candidate}")
            except ValueError:
                continue
            host = (parsed.hostname or "").lower().rstrip(".")
            if not host:
                continue
            normalized_url = _normalize_for_urlbert(parsed)
            entries.add(normalized_url)
            stripped_host = host[4:] if host.startswith("www.") else host
            if parsed.path not in ("", "/") or stripped_host not in SHARED_PATH_ONLY_HOSTS:
                entries.add(normalized_url.rstrip("/"))
            if stripped_host not in SHARED_PATH_ONLY_HOSTS:
                entries.add(host)
                entries.add(stripped_host)
    except Exception:
        return set()
    return entries


def _load_phishing_db_feed() -> set[str]:
    """Fetch Phishing.Database active domains feed with a 6s timeout; safe offline."""
    domains: set[str] = set()
    try:
        req = Request(
            PHISHING_DB_FEED_URL,
            headers={"User-Agent": "Sentinel-AI/1.0"},
        )
        with urlopen(req, timeout=PHISHING_DB_TIMEOUT_SECONDS) as response:
            if response.status != 200:
                return domains
            raw_text = response.read().decode("utf-8", errors="ignore")

        for line in raw_text.splitlines():
            entry = line.strip().lower().rstrip(".")
            if not entry or entry.startswith("#"):
                continue
            if "://" in entry:
                entry = (urlparse(entry).hostname or "").lower().rstrip(".")
            if entry:
                domains.add(entry)
                if entry.startswith("www."):
                    domains.add(entry[4:])
    except Exception:
        return set()
    return domains


def _background_load_phishing_db(application: FastAPI) -> None:
    loaded = _load_phishing_db_feed()
    if loaded:
        application.state.phishing_db_domains = loaded


def _compute_risk_level(probability: float) -> Literal["HIGH", "MEDIUM", "LOW"]:
    if probability >= 0.80:
        return "HIGH"
    if probability >= 0.45:
        return "MEDIUM"
    return "LOW"


def _extract_label_scores(raw_output) -> dict[str, float]:
    """Normalize single/nested transformers pipeline outputs into {UPPER_LABEL: score}."""
    predictions = raw_output[0] if raw_output and isinstance(raw_output[0], list) else raw_output
    if not isinstance(predictions, list):
        raise ValueError("Unexpected model output format.")
    return {str(item["label"]).upper(): float(item["score"]) for item in predictions}


def _strip_safe_otp_clauses(text: str) -> str:
    """Remove benign bank 'do not share OTP' warnings and link-free delivery handover OTP instructions."""
    cleaned = SAFE_OTP_WARNING_CLAUSE.sub(" ", text)
    if not URL_PRESENCE_PATTERN.search(text):
        cleaned = SAFE_DELIVERY_OTP_CLAUSE.sub(" ", cleaned)
    return cleaned


def _analyze_social_engineering_intents(text: str) -> tuple[float, list[str], str, bool]:
    """Detect conversational no-link social engineering scams with false-positive guards."""
    sanitized_text = _strip_safe_otp_clauses(text)
    intent_floor = 0.0
    intent_reasons: list[str] = []

    if any(pattern.search(sanitized_text) for pattern in OTP_THEFT_PATTERNS):
        intent_floor = max(intent_floor, 0.88)
        intent_reasons.append(
            "Social engineering alert: asks you to forward or share a private OTP/verification code"
        )

    has_giftcard_lure = bool(BOSS_GIFTCARD_PATTERN.search(text))
    if BOSS_AUTHORITY_PRETEXT_PATTERN.search(text) and has_giftcard_lure:
        intent_floor = max(intent_floor, 0.90)
        intent_reasons.append(
            "Workplace impersonation alert: requests urgent gift card purchases and code sharing under a busy/meeting pretext"
        )

    if (not has_giftcard_lure) and FAMILY_PHONE_PRETEXT_PATTERN.search(text) and FAMILY_PAYMENT_PATTERN.search(text):
        intent_floor = max(intent_floor, 0.86)
        intent_reasons.append(
            "Impersonation alert: combines a broken-phone/new-number excuse with an urgent money transfer request"
        )

    if PIG_BUTCHERING_HOOK_PATTERN.search(text) and CRYPTO_INVESTMENT_PATTERN.search(text):
        intent_floor = max(intent_floor, 0.82)
        intent_reasons.append(
            "Pig-butchering / investment scam pattern: uses a casual wrong-number hook to pitch crypto or trading income"
        )
    elif UNSOLICITED_PITCH_PATTERN.search(text) and UNSOLICITED_CHANNEL_PATTERN.search(text):
        intent_floor = max(intent_floor, 0.78)
        intent_reasons.append(
            "Pig-butchering / investment scam pattern: pitches guaranteed profits, trading signals, or daily crypto/task income"
        )

    is_benign_otp_notice = (
        intent_floor == 0.0
        and not URL_PRESENCE_PATTERN.search(text)
        and not DELIVERY_PAYMENT_OR_CALLBACK_PATTERN.search(text)
        and bool(SAFE_DELIVERY_OTP_CLAUSE.search(text) or SAFE_OTP_WARNING_CLAUSE.search(text))
    )

    return intent_floor, intent_reasons, sanitized_text, is_benign_otp_notice


def _extract_reasons(
    sanitized_text: str,
    verdict: Literal["SCAM", "SAFE"],
    intent_reasons: list[str] | None = None,
) -> list[str]:
    reasons = list(intent_reasons or [])
    for pattern, message in RED_FLAG_RULES:
        if pattern.search(sanitized_text) and message not in reasons:
            reasons.append(message)
    if reasons:
        return reasons
    return [DEFAULT_SCAM_REASON] if verdict == "SCAM" else [DEFAULT_SAFE_REASON]


def _extract_probabilities(raw_output) -> tuple[float, float]:
    """Extract (scam_prob, safe_prob) from DistilBERT smishing classifier output."""
    scores = _extract_label_scores(raw_output)
    scam_prob = scores.get("SCAM", scores.get("LABEL_1", 0.0))
    safe_prob = scores.get("SAFE", scores.get("LABEL_0", max(0.0, 1.0 - scam_prob)))

    scam_prob = min(max(scam_prob, 0.0), 1.0)
    safe_prob = min(max(safe_prob, 0.0), 1.0)
    return scam_prob, safe_prob


def _extract_url_phishing_probability(raw_output) -> float:
    """Extract LABEL_1 (fish/phishing) probability from URLBERT classifier output."""
    scores = _extract_label_scores(raw_output)
    phishing_prob = scores.get("LABEL_1", scores.get("FISH", scores.get("PHISHING", 0.0)))
    return min(max(phishing_prob, 0.0), 1.0)


def _is_ip_address(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _is_non_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        )
    except ValueError:
        return True


def _extract_root_domain(hostname: str) -> str:
    if _is_ip_address(hostname):
        return hostname
    parts = hostname.split(".")
    if len(parts) <= 2:
        return hostname
    if f"{parts[-2]}.{parts[-1]}" in TWO_PART_PUBLIC_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _parse_and_validate_url(raw_url: str):
    cleaned = raw_url.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise HTTPException(status_code=400, detail="Please provide a valid non-empty URL without spaces.")

    if "://" in cleaned:
        scheme = cleaned.split("://", 1)[0].lower()
        if scheme not in {"http", "https"}:
            raise HTTPException(status_code=400, detail="Only http:// and https:// website URLs are supported.")
        url_for_parsing = cleaned
    else:
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", cleaned) and not re.match(r"^[a-zA-Z0-9.-]+:\d+", cleaned):
            raise HTTPException(status_code=400, detail="Only http:// and https:// website URLs are supported.")
        url_for_parsing = f"http://{cleaned}"

    try:
        parsed = urlparse(url_for_parsing)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="That does not look like a valid website URL.") from exc

    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        raise HTTPException(status_code=400, detail="Could not find a valid domain name in that URL.")

    has_ip = _is_ip_address(hostname)
    if not has_ip:
        labels = hostname.split(".")
        valid_host = (
            len(labels) >= 2
            and len(labels[-1]) >= 2
            and all(label and len(label) <= 63 and re.match(r"^[a-z0-9-]+$", label) for label in labels)
        )
        if not valid_host:
            raise HTTPException(status_code=400, detail="Please enter a complete website domain (e.g., https://example.com).")

    return url_for_parsing, parsed, hostname, has_ip


def _normalize_for_urlbert(parsed) -> str:
    """Strip scheme and leading www., lowercase host, and ensure a trailing '/' if path is empty."""
    netloc = parsed.netloc.lower()
    if netloc.startswith("www."):
        netloc = netloc[4:]
    path = parsed.path if parsed.path else "/"
    query = f"?{parsed.query}" if parsed.query else ""
    fragment = f"#{parsed.fragment}" if parsed.fragment else ""
    return f"{netloc}{path}{query}{fragment}"


def _is_path_hosted_free_platform(check_host: str, path_lower: str) -> bool:
    if check_host == "sites.google.com":
        return path_lower.startswith("/view/") or path_lower == "/view" or path_lower.startswith("/site/") or path_lower == "/site"
    if check_host == "docs.google.com":
        return path_lower.startswith("/forms")
    if check_host in {"forms.gle", "linktr.ee"}:
        return bool(path_lower.strip("/"))
    if check_host in {"notion.site", "canva.site", "carrd.co"}:
        return bool(path_lower.strip("/"))
    return False


def _find_random_alphanumeric_slug(check_host: str, parsed, free_hosting_root: str | None) -> str | None:
    """Detect random letter+3+digit slugs (e.g. /view/cuni7634) on free hosting platforms."""
    path_lower = parsed.path.lower()
    raw_segments = [seg for seg in path_lower.split("/") if seg]

    # Skip Google Forms' internal /d/e/<form-id> token so normal forms aren't flagged as random slugs.
    if check_host == "docs.google.com" and path_lower.startswith("/forms/d/"):
        raw_segments = []

    ignored = {"view", "site", "forms", "viewform"}
    candidates: list[str] = [seg for seg in raw_segments if seg not in ignored]

    if free_hosting_root and check_host.endswith(f".{free_hosting_root}"):
        sub_prefix = check_host[: -len(f".{free_hosting_root}")]
        if sub_prefix:
            candidates.extend(part for part in sub_prefix.split(".") if part)

    for token in candidates:
        for subtoken in re.split(r"[-_]+", token):
            if re.search(r"[a-z]", subtoken) and sum(ch.isdigit() for ch in subtoken) >= 3:
                return token
    return None


def _analyze_lexical_signals(analyzed_url: str, parsed, hostname: str, has_ip: bool) -> dict:
    is_https = parsed.scheme.lower() == "https"
    root_domain = _extract_root_domain(hostname)
    tld = ""
    if not has_ip and "." in hostname:
        host_parts = hostname.split(".")
        two_part_tld = f".{host_parts[-2]}.{host_parts[-1]}" if len(host_parts) >= 2 else ""
        tld = two_part_tld if two_part_tld in RISKY_TLDS else f".{host_parts[-1]}"

    has_redirect_trick = ("@" in parsed.netloc) or ("@" in parsed.path) or ("//" in parsed.path)
    has_risky_tld = tld in RISKY_TLDS
    is_shortened = (not has_ip) and any(
        hostname == domain or hostname.endswith(f".{domain}") for domain in SHORTENER_DOMAINS
    )
    url_length = len(analyzed_url)
    is_long_url = url_length > 75
    too_many_dots = (not has_ip) and hostname.count(".") > 3
    multiple_hyphens = (not has_ip) and hostname.count("-") >= 2
    has_hyphen_in_host = (not has_ip) and ("-" in hostname)

    check_host = hostname[4:] if hostname.startswith("www.") else hostname
    path_lower = parsed.path.lower()

    matched_subdomain_root = next(
        (root for root in FREE_HOSTING_SUBDOMAIN_ROOTS if check_host != root and check_host.endswith(f".{root}")),
        None,
    )
    is_path_free_host = (not has_ip) and _is_path_hosted_free_platform(check_host, path_lower)
    is_free_hosting = (not has_ip) and (matched_subdomain_root is not None or is_path_free_host)
    is_dev_static_host = matched_subdomain_root in DEV_STATIC_HOSTING_ROOTS

    url_lower = analyzed_url.lower()
    host_and_path = f"{parsed.netloc.lower()}{path_lower}"

    spoofed_brands: list[str] = []
    matched_official_brand = False
    for brand, official_domains in OFFICIAL_BRAND_DOMAINS.items():
        search_target = path_lower if (root_domain in official_domains and is_path_free_host) else host_and_path
        if root_domain in official_domains and not is_path_free_host:
            matched_official_brand = True
            continue
        if brand == "sbi":
            brand_hit = bool(re.search(r"(?<![a-z])sbi|sbi(?![a-z])", search_target))
        else:
            brand_hit = brand in search_target
        if brand_hit:
            spoofed_brands.append(brand.upper())

    brand_spoof = len(spoofed_brands) > 0
    matched_phish_keywords = [
        kw for kw in PHISHING_KEYWORDS if (not matched_official_brand) and (kw in hostname or (kw == "kyc" and kw in url_lower))
    ]

    lure_matches = sorted({m.group(0).lower() for m in SCAM_LURE_PATTERN.finditer(host_and_path)})
    has_scam_lure = len(lure_matches) > 0
    random_slug = _find_random_alphanumeric_slug(check_host, parsed, matched_subdomain_root) if is_free_hosting else None

    matched_combo_brands: list[str] = []
    matched_combo_host_brands: list[str] = []
    for combo_brand in COMBO_BRAND_TOKENS:
        official_set = OFFICIAL_BRAND_DOMAINS.get(combo_brand, set())
        if root_domain in official_set and not is_path_free_host:
            continue
        target_str = path_lower if (root_domain in official_set and is_path_free_host) else host_and_path
        if combo_brand in target_str:
            matched_combo_brands.append(combo_brand)
        host_target = "" if (root_domain in official_set and is_path_free_host) else hostname
        if combo_brand in host_target:
            matched_combo_host_brands.append(combo_brand)

    combo_lure_hits = [m.group(0).lower() for m in COMBO_LURE_PATTERN.finditer(host_and_path)]
    is_combosquatting = len(matched_combo_brands) > 0 and len(combo_lure_hits) > 0
    is_combo_brand_in_host = len(matched_combo_host_brands) > 0 and not is_combosquatting

    lexical_reasons: list[str] = []
    if not is_https:
        lexical_reasons.append("Website link does not use an encrypted HTTPS connection.")
    if has_ip:
        lexical_reasons.append("Uses a raw IP address instead of a standard website domain name.")
    if has_redirect_trick:
        lexical_reasons.append("Contains an '@' symbol or '//' redirect trick to disguise the real destination.")
    if brand_spoof:
        lexical_reasons.append(
            f"Impersonates a known brand ({', '.join(spoofed_brands)}) on an unofficial or user-generated address."
        )
    if is_combosquatting:
        lexical_reasons.append(
            "Combosquatting detected: combines a popular brand/game name with high-risk lure keywords on an unofficial domain"
        )
    elif is_combo_brand_in_host:
        lexical_reasons.append(
            f"Domain includes a popular game/brand name ({', '.join(sorted(set(matched_combo_host_brands)))}) on an unofficial domain."
        )
    if matched_phish_keywords:
        lexical_reasons.append(
            f"Uses high-risk account keywords ({', '.join(matched_phish_keywords)}) inside an unverified address."
        )
    if has_scam_lure:
        lexical_reasons.append(
            f"Contains common scam/reward lure keywords ({', '.join(lure_matches)}) often seen in top-up, APK, or giveaway phishing links."
        )
    if random_slug:
        lexical_reasons.append(
            f"Uses a suspicious random alphanumeric slug ('{random_slug}') on a free hosting platform."
        )
    if has_risky_tld:
        lexical_reasons.append(f"Uses a commonly abused domain ending ({tld}) frequently seen in phishing campaigns.")
    if is_shortened:
        lexical_reasons.append("Uses a URL shortener, which hides the true destination website until clicked.")
    if is_long_url:
        lexical_reasons.append(f"Unusually long URL ({url_length} characters), often used to conceal phishing parameters.")
    if too_many_dots:
        lexical_reasons.append("Hostname contains excessive subdomains (more than 3 dots), a common spoofing pattern.")
    if multiple_hyphens:
        lexical_reasons.append("Domain contains multiple hyphens, commonly used in fake lookalike websites.")
    if is_free_hosting:
        lexical_reasons.append(
            "Hosted on a free user-generated platform where domain age and SSL belong to the host, not the page creator."
        )

    return {
        "is_https": is_https,
        "root_domain": root_domain,
        "has_redirect_trick": has_redirect_trick,
        "has_risky_tld": has_risky_tld,
        "is_shortened": is_shortened,
        "is_free_hosting_subdomain": is_free_hosting,
        "is_dev_static_host": is_dev_static_host,
        "has_hyphen_in_host": has_hyphen_in_host,
        "has_scam_lure": has_scam_lure,
        "has_random_slug": random_slug is not None,
        "url_length": url_length,
        "brand_spoof": brand_spoof,
        "is_combosquatting": is_combosquatting,
        "is_combo_brand_in_host": is_combo_brand_in_host,
        "has_phish_keywords": len(matched_phish_keywords) > 0,
        "reasons": lexical_reasons,
    }


def _check_dns(hostname: str) -> tuple[bool, str | None]:
    try:
        ascii_host = hostname.encode("idna").decode("ascii")
        resolved_ip = socket.gethostbyname(ascii_host)
        return True, resolved_ip
    except Exception:
        return False, None


def _check_ssl(hostname: str, resolved_ip: str | None) -> bool | None:
    if not resolved_ip or _is_non_public_ip(resolved_ip):
        return None
    try:
        ascii_host = hostname.encode("idna").decode("ascii")
        context = ssl.create_default_context()
        with socket.create_connection((ascii_host, 443), timeout=LIVE_CHECK_TIMEOUT_SECONDS) as raw_sock:
            with context.wrap_socket(raw_sock, server_hostname=ascii_host):
                return True
    except (ssl.SSLError, ConnectionRefusedError):
        return False
    except Exception:
        return None


def _check_domain_age_days(root_domain: str, has_ip: bool) -> int | None:
    if has_ip or not root_domain:
        return None
    try:
        ascii_domain = root_domain.encode("idna").decode("ascii")
        req = Request(
            f"https://rdap.org/domain/{ascii_domain}",
            headers={
                "Accept": "application/rdap+json, application/json",
                "User-Agent": "Sentinel-AI/1.0",
            },
        )
        with urlopen(req, timeout=LIVE_CHECK_TIMEOUT_SECONDS) as response:
            if response.status != 200:
                return None
            payload = json.loads(response.read().decode("utf-8", errors="ignore"))

        for event in payload.get("events", []):
            if str(event.get("eventAction", "")).lower() == "registration":
                raw_date = str(event.get("eventDate", "")).strip()
                if not raw_date:
                    continue
                parsed_dt = datetime.fromisoformat(raw_date.replace("Z", "+00:00"))
                if parsed_dt.tzinfo is None:
                    parsed_dt = parsed_dt.replace(tzinfo=timezone.utc)
                return max(0, (datetime.now(timezone.utc) - parsed_dt).days)
        return None
    except Exception:
        return None


def _run_live_domain_checks(hostname: str, root_domain: str, has_ip: bool) -> tuple[bool, str | None, bool | None, int | None]:
    """Run DNS, SSL, and RDAP domain age checks with strict 2-second timeouts."""
    executor = ThreadPoolExecutor(max_workers=3)
    try:
        dns_future = executor.submit(_check_dns, hostname)
        rdap_future = executor.submit(_check_domain_age_days, root_domain, has_ip)

        try:
            dns_resolves, resolved_ip = dns_future.result(timeout=LIVE_CHECK_TIMEOUT_SECONDS)
        except (FuturesTimeoutError, Exception):
            dns_resolves, resolved_ip = False, None

        ssl_valid: bool | None = None
        if dns_resolves and resolved_ip and not _is_non_public_ip(resolved_ip):
            ssl_future = executor.submit(_check_ssl, hostname, resolved_ip)
            try:
                ssl_valid = ssl_future.result(timeout=LIVE_CHECK_TIMEOUT_SECONDS + 0.3)
            except (FuturesTimeoutError, Exception):
                ssl_valid = None

        try:
            domain_age_days = rdap_future.result(timeout=LIVE_CHECK_TIMEOUT_SECONDS + 0.3)
        except (FuturesTimeoutError, Exception):
            domain_age_days = None

        return dns_resolves, resolved_ip, ssl_valid, domain_age_days
    finally:
        executor.shutdown(wait=False)


def _same_official_brand_domains(domain_a: str, domain_b: str) -> bool:
    for official_set in OFFICIAL_BRAND_DOMAINS.values():
        if domain_a in official_set and domain_b in official_set:
            return True
    return False


class _SafePublicRedirectHandler(HTTPRedirectHandler):
    """Block HTTP redirects pointing to private/loopback/reserved IPs (SSRF guard)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed_next = urlparse(newurl)
        if parsed_next.scheme.lower() not in {"http", "https"}:
            raise ValueError("Blocked non-HTTP redirect.")
        next_host = (parsed_next.hostname or "").lower().rstrip(".")
        if not next_host:
            raise ValueError("Blocked redirect without host.")
        if _is_ip_address(next_host):
            if _is_non_public_ip(next_host):
                raise ValueError("Blocked redirect to non-public IP.")
        else:
            _, resolved = _check_dns(next_host)
            if not resolved or _is_non_public_ip(resolved):
                raise ValueError("Blocked redirect to non-public destination.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _inspect_html_snippet(
    html_text: str,
    submitted_root: str,
    final_url: str,
    domain_age_days: int | None,
    is_free_hosting: bool,
) -> tuple[float, list[str]]:
    """Inspect up to 16 KB of static HTML for redirects, credential forms, and external form posts."""
    boost = 0.0
    html_reasons: list[str] = []
    final_parsed = urlparse(final_url)
    final_host = (final_parsed.hostname or "").lower().rstrip(".")
    final_root = _extract_root_domain(final_host) if final_host else submitted_root

    if final_root and final_root != submitted_root and not _same_official_brand_domains(submitted_root, final_root):
        boost += 0.20
        html_reasons.append(f"URL redirects across domains to an external destination ({final_root}).")

    html_lower = html_text.lower()
    page_root = final_root or submitted_root

    has_password_input = bool(re.search(r"<input\b[^>]*\btype\s*=\s*['\"]?password\b", html_lower))
    has_lure_input = bool(
        re.search(
            r"<input\b[^>]*\b(?:name|id|placeholder|aria-label)\s*=\s*['\"][^'\"]*\b(?:otp|cvv|player[\s_-]?id|uid|kyc)\b",
            html_lower,
        )
    )
    if (has_password_input or has_lure_input) and (
        domain_age_days is None or domain_age_days < 180 or is_free_hosting
    ):
        boost += 0.25
        html_reasons.append(
            "Page contains a password or sensitive credential/ID input form on an unestablished or free-hosted domain."
        )

    for action_match in re.finditer(r"<form\b[^>]*\baction\s*=\s*['\"]?(https?://[^'\"\s>]+)", html_lower):
        action_url = action_match.group(1)
        action_host = (urlparse(action_url).hostname or "").lower().rstrip(".")
        if not action_host:
            continue
        action_root = _extract_root_domain(action_host)
        if action_root != page_root and not _same_official_brand_domains(page_root, action_root):
            boost += 0.30
            html_reasons.append(f"Page form submits entered data to an external domain ({action_root}).")
            break

    return boost, html_reasons


def _run_lightweight_html_peek(
    analyzed_url: str,
    resolved_ip: str | None,
    submitted_root: str,
    domain_age_days: int | None,
    is_free_hosting: bool,
) -> tuple[float, list[str]]:
    """Read-only HTTP GET peek (max 16 KB, 2s timeout, no JS execution)."""
    if not resolved_ip or _is_non_public_ip(resolved_ip):
        return 0.0, []
    try:
        opener = build_opener(_SafePublicRedirectHandler())
        req = Request(
            analyzed_url,
            headers={
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
                ),
                "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
            },
        )
        with opener.open(req, timeout=HTML_PEEK_TIMEOUT_SECONDS) as response:
            raw_bytes = response.read(HTML_PEEK_MAX_BYTES)
            final_url = response.geturl() or analyzed_url
        html_text = raw_bytes.decode("utf-8", errors="ignore")
        return _inspect_html_snippet(
            html_text=html_text,
            submitted_root=submitted_root,
            final_url=final_url,
            domain_age_days=domain_age_days,
            is_free_hosting=is_free_hosting,
        )
    except Exception:
        return 0.0, []


@asynccontextmanager
async def lifespan(application: FastAPI):
    application.state.classifier = _load_classifier()
    try:
        application.state.url_classifier = _load_url_classifier()
        application.state.url_classifier_error = None
    except Exception as exc:
        application.state.url_classifier = None
        application.state.url_classifier_error = str(exc)
    application.state.openphish_entries = _load_openphish_feed()
    application.state.phishing_db_domains = set()
    phish_db_thread = threading.Thread(
        target=_background_load_phishing_db,
        args=(application,),
        daemon=True,
    )
    phish_db_thread.start()
    try:
        img_processor, img_model = _load_image_classifier()
        application.state.image_processor = img_processor
        application.state.image_model = img_model
        application.state.image_model_error = None
    except Exception as exc:
        application.state.image_processor = None
        application.state.image_model = None
        application.state.image_model_error = str(exc)
    yield
    application.state.classifier = None
    application.state.url_classifier = None
    application.state.openphish_entries = set()
    application.state.phishing_db_domains = set()
    application.state.image_processor = None
    application.state.image_model = None


app = FastAPI(title="Sentinel-AI Backend", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def health_check():
    return {"status": "ok", "service": "Sentinel-AI Backend"}


@app.post("/api/detect-smishing", response_model=DetectSmishingResponse)
def detect_smishing(payload: DetectSmishingRequest):
    classifier = getattr(app.state, "classifier", None)
    if classifier is None:
        classifier = _load_classifier()
        app.state.classifier = classifier

    try:
        raw_output = classifier(payload.text)
        raw_scam_prob, _ = _extract_probabilities(raw_output)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Model inference failed: {exc}") from exc

    intent_floor, intent_reasons, sanitized_text, is_benign_otp_notice = _analyze_social_engineering_intents(
        payload.text
    )
    red_flag_matches = [
        message for pattern, message in RED_FLAG_RULES if pattern.search(sanitized_text)
    ]

    if is_benign_otp_notice and not red_flag_matches:
        scam_prob = min(raw_scam_prob, 0.12)
        safe_prob = max(0.0, 1.0 - scam_prob)
        verdict: Literal["SCAM", "SAFE"] = "SAFE"
        risk_level = _compute_risk_level(scam_prob)
        confidence = round(safe_prob * 100, 2)
        reasons = [
            "Matches a standard bank OTP warning or delivery handover notice with no external links, payment requests, or code-forwarding tricks."
        ]
    else:
        scam_prob = min(max(max(raw_scam_prob, intent_floor), 0.0), 0.9999)
        safe_prob = max(0.0, 1.0 - scam_prob)

        verdict = "SCAM" if scam_prob >= 0.5 else "SAFE"
        risk_level = _compute_risk_level(scam_prob)

        winning_prob = scam_prob if verdict == "SCAM" else safe_prob
        confidence = round(winning_prob * 100, 2)
        reasons = _extract_reasons(sanitized_text, verdict, intent_reasons)

    return DetectSmishingResponse(
        verdict=verdict,
        risk_level=risk_level,
        confidence=confidence,
        scam_probability=round(scam_prob, 4),
        model_probability=round(raw_scam_prob, 4),
        reasons=reasons,
    )


@app.post("/api/detect-url", response_model=DetectUrlResponse)
def detect_url(payload: DetectUrlRequest):
    analyzed_url, parsed, hostname, has_ip = _parse_and_validate_url(payload.url)
    normalized_url = _normalize_for_urlbert(parsed)

    url_classifier = getattr(app.state, "url_classifier", None)
    if url_classifier is None:
        try:
            url_classifier = _load_url_classifier()
            app.state.url_classifier = url_classifier
            app.state.url_classifier_error = None
        except Exception as exc:
            raise HTTPException(
                status_code=503,
                detail=f"URL phishing model could not be loaded: {exc}",
            ) from exc

    try:
        raw_output = url_classifier(normalized_url)
        model_prob = _extract_url_phishing_probability(raw_output)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"URL model inference failed: {exc}") from exc

    lexical = _analyze_lexical_signals(analyzed_url, parsed, hostname, has_ip)
    dns_resolves, resolved_ip, ssl_valid, domain_age_days = _run_live_domain_checks(
        hostname,
        lexical["root_domain"],
        has_ip,
    )

    final_prob = model_prob
    reasons = list(lexical["reasons"])

    if domain_age_days is not None and domain_age_days < 30:
        final_prob += 0.30
        reasons.append(f"Domain registered less than 30 days ago ({domain_age_days} days old).")
    elif domain_age_days is not None and 30 <= domain_age_days <= 180:
        final_prob += 0.15
        reasons.append(f"Relatively young domain registered within the last 6 months ({domain_age_days} days old).")

    if lexical["brand_spoof"]:
        final_prob += 0.25
        min_spoof_score = (
            0.80
            if (lexical["has_risky_tld"] or not lexical["is_https"] or lexical["has_phish_keywords"])
            else 0.65
        )
        final_prob = max(final_prob, min_spoof_score)

    if lexical["is_combosquatting"]:
        final_prob = max(final_prob + 0.35, 0.62)
    elif lexical["is_combo_brand_in_host"]:
        final_prob = max(final_prob + 0.25, 0.55)

    if lexical["has_risky_tld"]:
        final_prob += 0.12

    if lexical["has_scam_lure"] and not lexical["is_free_hosting_subdomain"]:
        final_prob += 0.20

    if lexical["is_shortened"] and final_prob < 0.45:
        final_prob = 0.48

    if lexical["is_free_hosting_subdomain"]:
        if lexical["has_scam_lure"]:
            final_prob = max(final_prob + 0.35, 0.80)
        elif (
            lexical["has_random_slug"]
            or lexical["brand_spoof"]
            or lexical["is_combosquatting"]
            or lexical["is_combo_brand_in_host"]
            or lexical["has_phish_keywords"]
        ):
            final_prob = max(final_prob + 0.30, 0.55)
        elif not lexical["is_dev_static_host"]:
            final_prob += 0.25
            if lexical["has_hyphen_in_host"]:
                final_prob = max(final_prob, 0.48)

    openphish_entries = getattr(app.state, "openphish_entries", set())
    stripped_host = hostname[4:] if hostname.startswith("www.") else hostname
    normalized_candidates = {normalized_url}
    if parsed.path not in ("", "/") or stripped_host not in SHARED_PATH_ONLY_HOSTS:
        normalized_candidates.add(normalized_url.rstrip("/"))
    openphish_hit = bool(openphish_entries) and (
        bool(normalized_candidates & openphish_entries)
        or (stripped_host not in SHARED_PATH_ONLY_HOSTS and (hostname in openphish_entries or stripped_host in openphish_entries))
    )

    phishing_db_domains = getattr(app.state, "phishing_db_domains", set())
    phishing_db_hit = bool(phishing_db_domains) and (
        hostname in phishing_db_domains
        or stripped_host in phishing_db_domains
        or (
            not lexical["is_free_hosting_subdomain"]
            and stripped_host not in SHARED_PATH_ONLY_HOSTS
            and lexical["root_domain"] in phishing_db_domains
        )
    )

    html_suspicious = False
    if dns_resolves and final_prob < 0.80 and not openphish_hit and not phishing_db_hit:
        html_boost, html_reasons = _run_lightweight_html_peek(
            analyzed_url=analyzed_url,
            resolved_ip=resolved_ip,
            submitted_root=lexical["root_domain"],
            domain_age_days=domain_age_days,
            is_free_hosting=lexical["is_free_hosting_subdomain"],
        )
        if html_boost > 0.0:
            html_suspicious = True
            final_prob += html_boost
            reasons.extend(html_reasons)

    if (
        lexical["is_free_hosting_subdomain"]
        and lexical["is_dev_static_host"]
        and not lexical["has_scam_lure"]
        and not lexical["has_random_slug"]
        and not lexical["brand_spoof"]
        and not lexical["is_combosquatting"]
        and not lexical["is_combo_brand_in_host"]
        and not lexical["has_phish_keywords"]
        and not lexical["has_risky_tld"]
        and lexical["is_https"]
        and not has_ip
        and not lexical["has_redirect_trick"]
        and not html_suspicious
        and not openphish_hit
        and not phishing_db_hit
        and model_prob < 0.65
    ):
        # Keep clean free-hosted developer URLs (e.g. GitHub Pages project sites) below 0.45 SAFE.
        final_prob = min(final_prob, 0.42)

    has_severe_lexical = (
        has_ip
        or lexical["has_redirect_trick"]
        or lexical["brand_spoof"]
        or lexical["has_scam_lure"]
        or lexical["is_combosquatting"]
        or lexical["is_combo_brand_in_host"]
        or lexical["has_phish_keywords"]
    )
    if (
        domain_age_days is not None
        and domain_age_days > 730
        and ssl_valid is True
        and not has_severe_lexical
        and not lexical["has_risky_tld"]
        and not lexical["is_shortened"]
        and not lexical["is_free_hosting_subdomain"]
        and not html_suspicious
    ):
        final_prob -= 0.15

    if has_ip or lexical["has_redirect_trick"]:
        final_prob = max(final_prob, 0.85)

    if openphish_hit:
        final_prob = max(final_prob, 0.98)
        reasons.append("Matched an active phishing entry in the OpenPhish threat intelligence feed")

    if phishing_db_hit:
        final_prob = max(final_prob, 0.96)
        reasons.append("Matched an active malicious domain in the Phishing.Database threat feed")

    final_prob = min(max(final_prob, 0.0), 0.9999)

    if not dns_resolves:
        reasons.append("Domain does not currently resolve in DNS — analyzed via URL pattern model.")
    elif ssl_valid is False and lexical["is_https"]:
        reasons.append("HTTPS connection failed SSL certificate validation.")

    verdict: Literal["PHISHING", "SAFE"] = "PHISHING" if final_prob >= 0.5 else "SAFE"
    risk_level = _compute_risk_level(final_prob)
    winning_prob = final_prob if verdict == "PHISHING" else (1.0 - final_prob)
    confidence = round(winning_prob * 100, 2)

    if verdict == "SAFE" and lexical["is_free_hosting_subdomain"]:
        reasons.append("No scam lure keywords, suspicious random slugs, or brand-impersonation signals were detected in this URL.")
    elif verdict == "SAFE" and not reasons:
        if domain_age_days is not None and domain_age_days > 730 and ssl_valid:
            reasons.append(
                f"Uses valid HTTPS encryption on an established domain ({domain_age_days} days old) with no phishing patterns."
            )
        else:
            reasons.append("URL pattern analysis and domain checks found no common phishing indicators.")
    elif verdict == "PHISHING" and not reasons:
        reasons.append("The URLBERT AI model detected URL patterns strongly associated with phishing links.")

    return DetectUrlResponse(
        verdict=verdict,
        risk_level=risk_level,
        confidence=confidence,
        phishing_probability=round(final_prob, 4),
        model_probability=round(model_prob, 4),
        analyzed_url=analyzed_url,
        checks=UrlChecksResult(
            is_https=lexical["is_https"],
            domain=hostname,
            domain_age_days=domain_age_days,
            ssl_valid=ssl_valid,
            dns_resolves=dns_resolves,
            has_ip_address=has_ip,
            is_shortened=lexical["is_shortened"],
            is_free_hosting_subdomain=lexical["is_free_hosting_subdomain"],
            url_length=lexical["url_length"],
        ),
        reasons=reasons,
    )


@app.post("/api/detect-image", response_model=DetectImageResponse)
async def detect_image(file: UploadFile = File(...)):
    raw_bytes = await file.read(MAX_IMAGE_BYTES + 1)
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded image file is empty.")
    if len(raw_bytes) > MAX_IMAGE_BYTES:
        raise HTTPException(status_code=413, detail="Image file exceeds the 10 MB size limit.")

    partial_raw_tag, full_raw_tag = _scan_raw_provenance_markers(raw_bytes)

    try:
        opened_img = Image.open(BytesIO(raw_bytes))
        img_format = (opened_img.format or "").upper()
        if img_format not in {"JPEG", "PNG", "WEBP"}:
            raise HTTPException(status_code=400, detail="Only JPG, PNG, and WEBP images are supported.")
        exif_summary, has_hardware_camera, datetime_original, editor_match = _inspect_image_metadata(opened_img)
        opened_img.load()
        image = ImageOps.exif_transpose(opened_img).convert("RGB")
    except HTTPException:
        raise
    except Image.DecompressionBombError as exc:
        raise HTTPException(status_code=400, detail="Image dimensions are too large to process safely.") from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid or corrupted image file: {exc}") from exc

    detected_full_tag = exif_summary.ai_signature_found or (None if partial_raw_tag else full_raw_tag)
    if partial_raw_tag and not exif_summary.ai_signature_found:
        exif_summary = ExifSummary(
            has_exif=True,
            camera=exif_summary.camera,
            software=exif_summary.software,
            ai_signature_found=partial_raw_tag,
        )
    elif detected_full_tag and not exif_summary.ai_signature_found:
        exif_summary = ExifSummary(
            has_exif=True,
            camera=exif_summary.camera,
            software=exif_summary.software,
            ai_signature_found=detected_full_tag,
        )

    image_processor = getattr(app.state, "image_processor", None)
    image_model = getattr(app.state, "image_model", None)
    if image_processor is None or image_model is None:
        try:
            image_processor, image_model = _load_image_classifier()
            app.state.image_processor = image_processor
            app.state.image_model = image_model
            app.state.image_model_error = None
        except Exception as exc:
            raise HTTPException(
                status_code=503,
                detail=f"Image authenticity model could not be loaded: {exc}",
            ) from exc

    try:
        with torch.no_grad():
            inputs = image_processor(images=image, return_tensors="pt")
            inputs = {key: tensor.to("cpu") for key, tensor in inputs.items()}
            logits = image_model(**inputs).logits
            probs = (logits / 2.0).softmax(-1)[0]
            full_real_prob = float(probs[0].item())
            full_fake_prob = float(probs[1].item())
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Image model inference failed: {exc}") from exc

    if detected_full_tag and full_fake_prob < 0.94:
        full_fake_prob = 0.94
        full_real_prob = round(1.0 - full_fake_prob, 6)

    region_scores: dict[str, float] | None = None
    best_region: str | None = None
    max_patch_prob: float | None = None
    median_patch_prob: float | None = None
    patch_contrast: float = 0.0

    if full_fake_prob < 0.72 and image.width >= MIN_PATCH_SCAN_DIM and image.height >= MIN_PATCH_SCAN_DIM:
        try:
            named_crops = _build_region_crops(image)
            crop_names = [name for name, _ in named_crops]
            crop_images = [crop_img for _, crop_img in named_crops]
            with torch.no_grad():
                crop_inputs = image_processor(images=crop_images, return_tensors="pt")
                crop_inputs = {key: tensor.to("cpu") for key, tensor in crop_inputs.items()}
                crop_logits = image_model(**crop_inputs).logits
                crop_fake_probs = (crop_logits / 2.0).softmax(-1)[:, 1].tolist()

            region_probs = {
                name: float(prob) for name, prob in zip(crop_names, crop_fake_probs)
            }
            region_scores = {
                name: round(prob * 100, 1) for name, prob in region_probs.items()
            }
            best_region = max(region_probs, key=region_probs.get)
            max_patch_prob = region_probs[best_region]
            median_patch_prob = float(np.median(list(region_probs.values())))
            patch_contrast = max_patch_prob - median_patch_prob
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Multi-crop region inference failed: {exc}") from exc

    try:
        ela_score, ela_heatmap_base64 = _compute_ela_analysis(image)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"ELA forensics analysis failed: {exc}") from exc

    reasons: list[str] = []
    patch_hit = (
        max_patch_prob is not None
        and median_patch_prob is not None
        and best_region is not None
        and (max_patch_prob >= 0.85 or (max_patch_prob >= 0.72 and patch_contrast >= 0.25))
    )

    if full_fake_prob >= 0.72:
        verdict: Literal["AI-GENERATED / DEEPFAKE", "PARTIALLY AI-EDITED", "SUSPICIOUS", "AUTHENTIC"] = (
            "AI-GENERATED / DEEPFAKE"
        )
        risk_level: Literal["HIGH", "MEDIUM", "LOW"] = "HIGH"
        effective_fake_prob = full_fake_prob
        effective_real_prob = max(0.0, 1.0 - effective_fake_prob)
        confidence = round(effective_fake_prob * 100, 1)
        reasons.append(
            f"OpenFake SwinV2 vision forensics detected strong AI/deepfake generation patterns ({round(effective_fake_prob * 100, 1)}% synthetic probability)."
        )
    elif patch_hit or partial_raw_tag is not None:
        verdict = "PARTIALLY AI-EDITED"
        if patch_hit and max_patch_prob is not None and median_patch_prob is not None and best_region is not None:
            risk_level = "HIGH" if max_patch_prob >= 0.85 else "MEDIUM"
            effective_fake_prob = max(full_fake_prob, max_patch_prob)
            reasons.append(
                f"Localized AI manipulation detected in the {best_region} region ({round(max_patch_prob * 100, 1)}% AI score vs {round(median_patch_prob * 100, 1)}% median across the photo)"
            )
        else:
            risk_level = "MEDIUM"
            effective_fake_prob = max(full_fake_prob, max_patch_prob or 0.0, 0.65)
            reasons.append(
                f"Partial AI editing metadata detected ({partial_raw_tag}) indicating localized generative modification."
            )
        effective_real_prob = max(0.0, 1.0 - effective_fake_prob)
        confidence = round(effective_fake_prob * 100, 1)
    elif full_fake_prob >= 0.50:
        verdict = "SUSPICIOUS"
        risk_level = "MEDIUM"
        effective_fake_prob = full_fake_prob
        effective_real_prob = max(0.0, 1.0 - effective_fake_prob)
        confidence = round(effective_fake_prob * 100, 1)
        reasons.append(
            f"OpenFake SwinV2 vision forensics flagged borderline synthetic patterns ({round(effective_fake_prob * 100, 1)}% synthetic probability)."
        )
    else:
        verdict = "AUTHENTIC"
        risk_level = "LOW"
        effective_fake_prob = full_fake_prob
        effective_real_prob = full_real_prob
        confidence = round(effective_real_prob * 100, 1)
        reasons.append(
            f"OpenFake SwinV2 vision forensics indicates an authentic real image ({round(effective_real_prob * 100, 1)}% real probability)."
        )

    class_scores = {
        "AI / Deepfake": round(effective_fake_prob * 100, 1),
        "Real": round(effective_real_prob * 100, 1),
    }

    if partial_raw_tag:
        partial_note = f"Partial AI-edit provenance tag detected in raw metadata: {partial_raw_tag}"
        if partial_note not in reasons:
            reasons.append(partial_note)
    if detected_full_tag:
        reasons.append(f"AI generator provenance signature detected in metadata: {detected_full_tag}")
    if has_hardware_camera and exif_summary.camera:
        capture_note = f" captured on {datetime_original}" if datetime_original else ""
        reasons.append(f"Valid camera hardware EXIF found ({exif_summary.camera}{capture_note}).")
    if editor_match:
        reasons.append(f"Editing software trace found in metadata ({editor_match}).")
    if not exif_summary.has_exif:
        reasons.append("Metadata stripped (common in screenshots and social media downloads)")

    reasons.append(f"Error Level Analysis heatmap generated (compression disparity score: {ela_score}/100).")

    return DetectImageResponse(
        verdict=verdict,
        risk_level=risk_level,
        confidence=confidence,
        class_scores=class_scores,
        region_scores=region_scores,
        exif_summary=exif_summary,
        ela_score=ela_score,
        ela_heatmap_base64=ela_heatmap_base64,
        reasons=reasons,
    )
