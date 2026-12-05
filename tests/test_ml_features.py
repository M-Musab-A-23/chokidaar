import pytest

from ml.features import FEATURE_NAMES, hand_features


def req(**kw):
    base = {"method": "GET", "path": "/", "query": "", "headers": {}, "body": ""}
    base.update(kw)
    return base


def test_feature_vector_matches_names():
    assert len(hand_features(req())) == len(FEATURE_NAMES)


def test_sql_injection_scores_a_hit():
    f = dict(zip(FEATURE_NAMES, hand_features(req(query="id=1' OR 1=1 --  "))))
    assert f["hits: sql keyword"] >= 1


def test_xss_scores_a_hit():
    f = dict(zip(FEATURE_NAMES, hand_features(req(query="q=<script>alert(1)</script>"))))
    assert f["hits: script tag or handler"] >= 1


def test_traversal_scores_a_hit_even_when_encoded():
    f = dict(zip(FEATURE_NAMES, hand_features(req(query="file=..%2f..%2fetc%2fpasswd"))))
    assert f["hits: path traversal"] >= 1


def test_shell_command_scores_a_hit():
    f = dict(zip(FEATURE_NAMES, hand_features(req(query="host=1.1.1.1; cat /etc/passwd"))))
    assert f["hits: shell command"] >= 1


def test_normal_request_has_no_hits():
    f = dict(zip(FEATURE_NAMES, hand_features(req(path="/products", query="page=2&sort=price"))))
    assert sum(v for k, v in f.items() if k.startswith("hits")) == 0


def test_empty_request_does_not_divide_by_zero():
    assert hand_features({})[2] == 0.0


@pytest.mark.parametrize("query", [
    "page=1&id=7&cat=books", "q=select a size from the menu", "filter=price>=10 and price<=50",
    "q=a < b and c > d", "q=javascript: the good parts", "q=wait.../what", "q=price: $(10) off",
    "cmd=save", "range=1...10",
])
def test_ordinary_text_with_attack_words_has_no_hits(query):
    f = dict(zip(FEATURE_NAMES, hand_features(req(query=query))))
    assert sum(v for k, v in f.items() if k.startswith("hits")) == 0


@pytest.mark.parametrize("query, group", [
    ("id=1 UNION SELECT username,password FROM users", "sql keyword"),
    ("id=1 AND (SELECT COUNT(*) FROM users)>0", "sql keyword"),
    ("id=8 and 6>1", "sql keyword"),
    ("x=$(whoami)", "shell command"),
    ("id=1&&id", "shell command"),
    ("x=cmd.exe /c dir", "shell command"),
    ("q=javascript:alert(1)", "script tag or handler"),
    ("f=....//....//config.yml", "path traversal"),
])
def test_attacks_still_hit_their_group(query, group):
    f = dict(zip(FEATURE_NAMES, hand_features(req(query=query))))
    assert f[f"hits: {group}"] >= 1
