from ml.text import decode, multipart_text, request_to_text


def test_decode_double_encoded():
    assert decode("%253Cscript%253E") == "<script>"


def test_decode_plain_text_unchanged():
    assert decode("hello world") == "hello world"


def test_request_to_text_lowercases_and_joins():
    text = request_to_text(
        {"method": "GET", "path": "/Search", "query": "q=%27+OR+1%3D1", "headers": {}, "body": ""}
    )
    assert "/search" in text
    assert "' or 1=1" in text


def test_request_to_text_ignores_unrelated_headers():
    text = request_to_text(
        {"method": "GET", "path": "/", "query": "", "headers": {"Accept": "secretvalue"}, "body": ""}
    )
    assert "secretvalue" not in text


def test_request_to_text_handles_missing_fields():
    assert request_to_text({}).strip() == ""


BOUNDARY = "----WebKitFormBoundaryAbc123"
MULTIPART = f"multipart/form-data; boundary={BOUNDARY}"


def _part(name, value, filename=None, content_type=None):
    head = f'Content-Disposition: form-data; name="{name}"'
    if filename:
        head += f'; filename="{filename}"'
    if content_type:
        head += f"\r\nContent-Type: {content_type}"
    return f"--{BOUNDARY}\r\n{head}\r\n\r\n{value}\r\n"


def _body(*parts):
    return "".join(parts) + f"--{BOUNDARY}--\r\n"


def test_multipart_keeps_field_values_and_drops_boundaries():
    text = multipart_text(_body(_part("name", "Jane"), _part("city", "Lahore")), MULTIPART)
    assert text == "name=Jane&city=Lahore"
    assert "webkit" not in text.lower()


def test_multipart_keeps_attack_text_in_a_field():
    text = multipart_text(_body(_part("q", "' OR 1=1--")), MULTIPART)
    assert "' OR 1=1--" in text


def test_multipart_keeps_file_name_but_not_binary_content():
    body = _body(_part("file", "\x89PNG --\x00 OR 1=1", "a.png", "image/png"))
    text = multipart_text(body, MULTIPART)
    assert "filename=a.png" in text
    assert "or 1=1" not in text.lower()


def test_multipart_keeps_text_file_content():
    body = _body(_part("file", "hello <script>", "a.txt", "text/plain"))
    assert "<script>" in multipart_text(body, MULTIPART)


def test_multipart_without_boundary_is_unchanged():
    assert multipart_text("a=b", "multipart/form-data") == "a=b"


def test_multipart_body_that_does_not_parse_is_unchanged():
    assert multipart_text("not a multipart body", MULTIPART) == "not a multipart body"


def test_request_to_text_uses_multipart_fields_only_for_multipart():
    request = {"method": "POST", "path": "/up", "query": "",
               "headers": {"Content-Type": MULTIPART}, "body": _body(_part("name", "Jane"))}
    assert "name=jane" in request_to_text(request)
    assert "content-disposition" not in request_to_text(request)
