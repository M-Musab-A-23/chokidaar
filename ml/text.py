"""Turn a request dict into one normalised string for the classifier."""
import re
from urllib.parse import unquote_plus

KEPT_HEADERS = ("user-agent", "referer", "cookie", "content-type", "x-forwarded-for")


def decode(value: str, rounds: int = 2) -> str:
    """URL-decode repeatedly so double-encoded payloads are exposed."""
    for _ in range(rounds):
        decoded = unquote_plus(value)
        if decoded == value:
            break
        value = decoded
    return value


_BOUNDARY = re.compile(r'boundary="?([^";]+)"?', re.IGNORECASE)
_PART_NAME = re.compile(r'\bname="([^"]*)"', re.IGNORECASE)
_PART_FILE = re.compile(r'\bfilename="([^"]*)"', re.IGNORECASE)
_TEXT_TYPES = ("text/", "application/json", "application/xml", "application/x-www-form-urlencoded")


def multipart_text(body: str, content_type: str) -> str:
    """Reduce a multipart/form-data body to `name=value` pairs joined with `&`.

    The boundary lines and part headers are the same in every upload and look
    like SQL comments (`--`) to the classifier, so only the field names, file
    names and the values that can carry text are kept. File content is kept
    only for text types: binary data is not inspected. Anything that does not
    parse is returned unchanged.
    """
    match = _BOUNDARY.search(content_type or "")
    if not match:
        return body
    marker = "--" + match.group(1)
    if marker not in body:
        return body
    pairs = []
    for part in body.split(marker)[1:]:
        if part.startswith("--"):
            break
        head, sep, value = part.lstrip("\r\n").partition("\r\n\r\n")
        if not sep:
            head, sep, value = part.lstrip("\r\n").partition("\n\n")
        if not sep:
            continue
        name = _PART_NAME.search(head)
        filename = _PART_FILE.search(head)
        part_type = re.search(r"content-type:\s*([^\r\n;]+)", head, re.IGNORECASE)
        value = value[:-2] if value.endswith("\r\n") else value
        if filename:
            pairs.append(f"filename={filename.group(1)}")
            if not (part_type and part_type.group(1).strip().lower().startswith(_TEXT_TYPES)):
                continue
        pairs.append(f"{name.group(1) if name else 'field'}={value}")
    return "&".join(pairs)


def request_to_text(request: dict) -> str:
    """Join the parts of a request that can carry an attack, decoded and lower-cased."""
    headers = request.get("headers") or {}
    header_text = " ".join(
        str(v) for k, v in headers.items() if str(k).lower() in KEPT_HEADERS
    )
    body = str(request.get("body") or "")
    content_type = next((str(v) for k, v in headers.items() if str(k).lower() == "content-type"), "")
    if "multipart/" in content_type.lower():
        body = multipart_text(body, content_type)
    parts = [
        str(request.get("method") or ""),
        str(request.get("path") or ""),
        str(request.get("query") or ""),
        header_text,
        body,
    ]
    return decode(" ".join(parts)).lower()
