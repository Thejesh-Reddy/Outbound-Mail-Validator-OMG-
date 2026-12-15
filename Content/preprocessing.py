
import base64
import binascii
import html
import re
import unicodedata

from urllib.parse import unquote
from bs4 import BeautifulSoup


MAX_TEXT_LENGTH = 200_000
MAX_DECODED_ITEMS = 10

INVISIBLE_CHARS = re.compile(
    r"[\u200b\u200c\u200d\u200e\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\u00ad]"
)

BASE64_PATTERN = re.compile(
    r"(?<![A-Za-z0-9+/])"
    r"[A-Za-z0-9+/]{24,4096}={0,2}"
    r"(?![A-Za-z0-9+/])"
)


def normalize_unicode(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    return INVISIBLE_CHARS.sub("", text)


def extract_html_text(text: str) -> str:
    soup = BeautifulSoup(text, "html.parser")

    for tag in soup(["script", "style"]):
        tag.decompose()

    return soup.get_text(" ", strip=True)


def decode_base64_candidates(text: str) -> list[str]:
    decoded_items = []

    for index, match in enumerate(
        BASE64_PATTERN.finditer(text)
    ):
        if index >= MAX_DECODED_ITEMS:
            break

        token = match.group(0)

        try:
            padded = token + "=" * (-len(token) % 4)

            decoded = base64.b64decode(
                padded,
                validate=True
            ).decode("utf-8")

            if not decoded.strip():
                continue

            printable_ratio = sum(
                char.isprintable() or char.isspace()
                for char in decoded
            ) / len(decoded)

            if printable_ratio >= 0.95:
                decoded_items.append(decoded)

        except (
            ValueError,
            UnicodeDecodeError,
            binascii.Error
        ):
            continue

    return decoded_items


def normalize_content(text: str) -> str:
    text = str(text or "")[:MAX_TEXT_LENGTH]

    text = html.unescape(text)
    text = normalize_unicode(text)

    return " ".join(text.split())


def email_to_text(subject: str, body: str) -> str:
    subject = normalize_content(subject)
    raw_body = str(body or "")[:MAX_TEXT_LENGTH]

    visible_body = normalize_content(
        extract_html_text(raw_body)
    )

    original = f"{subject} {visible_body}".strip()

    variants = [original]

    # Preserve original text and inspect URL-decoded text.
    url_decoded = normalize_content(unquote(original))

    if url_decoded != original:
        variants.append(url_decoded)

    # Inspect readable encoded content.
    for decoded in decode_base64_candidates(original):
        variants.append(normalize_content(decoded))

    return "\n".join(
        dict.fromkeys(
            item for item in variants if item
        )
    )[:MAX_TEXT_LENGTH]
