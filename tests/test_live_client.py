"""The sender used by the live attack tests."""
import socket
import threading

import pytest

from tests.attacks.live import is_block, local_address, send, target


def exchange(payload: dict, reply: bytes = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"):
    """Send one payload to a socket that keeps the raw request."""
    server = socket.create_server(("127.0.0.1", 0))
    server.settimeout(5)
    received = []

    def serve():
        connection, _ = server.accept()
        with connection:
            connection.settimeout(5)
            data = b""
            while b"\r\n\r\n" not in data:
                data += connection.recv(65536)
            head, _, body = data.partition(b"\r\n\r\n")
            length = next((int(line.split(b":")[1]) for line in head.lower().split(b"\r\n")
                           if line.startswith(b"content-length:")), 0)
            while len(body) < length:
                body += connection.recv(65536)
            received.append((head, body))
            connection.sendall(reply)

    thread = threading.Thread(target=serve)
    thread.start()
    try:
        response = send(f"http://127.0.0.1:{server.getsockname()[1]}", payload, timeout=5)
    finally:
        thread.join()
        server.close()
    return received[0], response


def test_attack_paths_are_sent_as_written():
    payload = {"path": "/a/../../etc/passwd", "query": "q=<script>'#x y\n"}
    (head, _), (status, _, body) = exchange(payload)
    assert head.split(b"\r\n")[0] == b"GET /a/../../etc/passwd?q=<script>'%23x%20y%0A HTTP/1.1"
    assert (status, body) == (200, b"ok")


def test_existing_percent_encoding_is_not_encoded_again():
    assert target({"query": "id=1%2527%20or"}) == "/?id=1%2527%20or"
    assert target({"path": "/café"}) == "/caf%C3%A9"


def test_method_headers_and_body_are_sent():
    payload = {"method": "POST", "headers": {"User-Agent": "' or 1=1--"}, "body": "a=é"}
    (head, body), _ = exchange(payload)
    lines = head.split(b"\r\n")
    assert lines[0] == b"POST / HTTP/1.1"
    assert b"user-agent: ' or 1=1--" in lines and b"content-length: 4" in lines
    assert sum(line.lower().startswith(b"user-agent:") for line in lines) == 1
    assert body == "a=é".encode("utf-8")


@pytest.mark.parametrize("url", ["http://example.com", "http://192.168.1.5:8080",
                                 "https://example.com", "ftp://127.0.0.1", "localhost:8080"])
def test_payloads_are_only_sent_to_this_machine(url):
    with pytest.raises(ValueError):
        local_address(url)


def test_https_on_this_machine_is_allowed():
    assert local_address("https://127.0.0.1:8443") == ("127.0.0.1", 8443)
    assert local_address("https://localhost") == ("localhost", 443)


def test_a_403_of_the_app_is_not_counted_as_a_block():
    ours = {"content-type": "text/plain; charset=utf-8", "x-content-type-options": "nosniff"}
    assert is_block(403, ours)
    assert not is_block(403, {"content-type": "text/html", "x-content-type-options": "nosniff"})
    assert not is_block(200, ours)


def test_multipart_body_keeps_its_line_endings():
    boundary = "----WebKitFormBoundaryTest"
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\nJane\r\n"
            f"--{boundary}--\r\n")
    payload = {"method": "POST", "path": "/upload", "body": body,
               "headers": {"content-type": f"multipart/form-data; boundary={boundary}"}}
    (head, received), _ = exchange(payload)
    assert received == body.encode()
    assert f"content-length: {len(body)}".encode() in head.lower()
