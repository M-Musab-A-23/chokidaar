from ml.evaluate_samples import as_request, check, holdout_samples, payload_samples, report


class StubModel:
    def __init__(self, scores):
        self.scores = scores

    def predict_proba(self, requests):
        return [self.scores.get(r["query"], 0.0) for r in requests]


def test_as_request_fills_defaults_and_browser_headers():
    r = as_request({"query": "q=1", "headers": {"Cookie": "a=b"}})
    assert (r["method"], r["path"], r["query"]) == ("GET", "/", "q=1")
    assert r["headers"]["cookie"] == "a=b" and "user-agent" in r["headers"]


def test_a_body_makes_it_a_post_unless_the_method_is_given():
    assert as_request({"body": "a=1"})["method"] == "POST"
    assert as_request({"body": "a=1", "method": "PUT"})["method"] == "PUT"


def test_both_sample_sets_load():
    for normal, attacks in (payload_samples(), holdout_samples()):
        assert normal and attacks


def test_check_counts_blocks_from_the_classifier_and_the_rules():
    normal = [as_request({"query": "q=fine"}), as_request({"query": "q=odd"})]
    attacks = [as_request({"query": "q=<script>alert(1)</script>"}), as_request({"query": "q=sneaky"})]
    result = check(StubModel({"q=odd": 0.9}), normal, attacks)
    assert [r["query"] for r in result["normal_blocked"]] == ["q=odd"]
    assert [r["query"] for r in result["attacks_missed"]] == ["q=sneaky"]
    assert "blocked 1 of 2" in report("x", result)


def test_threshold_is_respected():
    normal = [as_request({"query": "q=odd"})]
    assert check(StubModel({"q=odd": 0.9}), normal, [], threshold=0.95)["normal_blocked"] == []
