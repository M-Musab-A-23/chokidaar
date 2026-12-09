"""The classifier must let ordinary multipart posts through and still catch attacks in them."""
import pytest

from ml.predict import predict

BOUNDARY = "----WebKitFormBoundaryAbc123"


def _part(name, value, filename=None, content_type=None):
    head = f'Content-Disposition: form-data; name="{name}"'
    if filename:
        head += f'; filename="{filename}"'
    if content_type:
        head += f"\r\nContent-Type: {content_type}"
    return f"--{BOUNDARY}\r\n{head}\r\n\r\n{value}\r\n"


def _request(*parts):
    return {
        "method": "POST", "path": "/upload", "query": "",
        "headers": {"content-type": f"multipart/form-data; boundary={BOUNDARY}",
                    "user-agent": "Mozilla/5.0"},
        "body": "".join(parts) + f"--{BOUNDARY}--\r\n",
    }


NORMAL = {
    "one field": [_part("name", "Jane")],
    "several fields": [_part("name", "Jane Doe"), _part("email", "jane@example.com"),
                       _part("comment", "I want to select a plan from the list")],
    "image upload": [_part("title", "holiday"), _part("file", "\x89PNG\r\n--\x00\x01 OR 1=1", "photo.png", "image/png")],
    "text upload": [_part("file", "hello world\nline two", "notes.txt", "text/plain")],
    "empty field": [_part("note", "")],
}

ATTACKS = {
    "sql injection in a field": [_part("name", "' OR 1=1--")],
    "script in a field": [_part("comment", "<script>alert(1)</script>")],
    "traversal in the file name": [_part("file", "x", "../../../etc/passwd", "text/plain")],
    "sql injection in a text file": [_part("file", "' UNION SELECT username,password FROM users--", "a.txt", "text/plain")],
}


@pytest.mark.parametrize("parts", NORMAL.values(), ids=NORMAL.keys())
def test_normal_multipart_post_is_allowed(parts):
    assert predict(_request(*parts))["label"] == "benign"


@pytest.mark.parametrize("parts", ATTACKS.values(), ids=ATTACKS.keys())
def test_attack_inside_multipart_post_is_blocked(parts):
    assert predict(_request(*parts))["label"] == "malicious"
