"""Held-out check of the whole detector (rules, then classifier) on the sample payloads.

The samples in tests/attacks/payloads.json are never used for training, so this shows
how the shipped setup treats requests it has not seen: no normal sample may be blocked
and every attack must be."""
import json
from pathlib import Path

import pytest

from ml import predict as predict_module
from ml.predict import predict
from proxy.rules import first_match

PAYLOADS = Path(__file__).parent / "attacks" / "payloads.json"
BROWSER = {
    "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/126.0 Safari/537.36",
    "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
}


def samples(kind: str) -> list:
    data = json.loads(PAYLOADS.read_text(encoding="utf-8"))
    out = []
    for attack_type, groups in data.items():
        if attack_type.startswith("_"):
            continue
        for i, parts in enumerate(groups[kind]):
            request = {"method": "GET", "path": "/", "query": "", "headers": dict(BROWSER), "body": ""}
            for key, value in parts.items():
                if key == "headers":
                    request["headers"].update({k.lower(): v for k, v in value.items()})
                else:
                    request[key] = value
            if request["body"] and "method" not in parts:
                request["method"] = "POST"
            out.append(pytest.param(request, id=f"{attack_type}-{i}"))
    return out


def blocked(request: dict) -> bool:
    return first_match(request) is not None or predict(request)["label"] == "malicious"


@pytest.fixture(autouse=True, scope="module")
def _fresh_model(tmp_path_factory):
    predict_module.load(str(tmp_path_factory.mktemp("m") / "missing.joblib"))


@pytest.mark.parametrize("request_", samples("benign"))
def test_normal_samples_are_not_blocked(request_):
    assert not blocked(request_), predict(request_)


@pytest.mark.parametrize("request_", samples("malicious"))
def test_attack_samples_are_blocked(request_):
    assert blocked(request_)
