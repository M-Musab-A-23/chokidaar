"""How the whole detector (rules, then classifier) treats hand-written samples.

Usage: python -m ml.evaluate_samples [--csic [DIR]] [--threshold T]

Two sets, neither used for training:
- tests/attacks/payloads.json: the sample payloads also used by the rule and live tests;
- ml/holdout.json: normal requests and attacks written separately and never used to tune
  the training data or the features.
"""
import argparse
import json
from pathlib import Path

from ml.csic import DEFAULT_DIR as CSIC_DIR
from ml.predict import DEFAULT_THRESHOLD
from ml.train import train
from proxy.rules import first_match

ROOT = Path(__file__).resolve().parent.parent
PAYLOADS = ROOT / "tests" / "attacks" / "payloads.json"
HOLDOUT = ROOT / "ml" / "holdout.json"
BROWSER = {
    "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/126.0 Safari/537.36",
    "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
}


def as_request(parts: dict) -> dict:
    """A full request from the parts a sample gives, with browser headers by default."""
    request = {"method": "GET", "path": "/", "query": "", "headers": dict(BROWSER), "body": ""}
    for key, value in parts.items():
        if key == "headers":
            request["headers"].update({k.lower(): v for k, v in value.items()})
        else:
            request[key] = value
    if request["body"] and "method" not in parts:
        request["method"] = "POST"
    return request


def payload_samples(path=PAYLOADS) -> tuple:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    normal, attacks = [], []
    for attack_type, groups in data.items():
        if attack_type.startswith("_"):
            continue
        normal += [as_request(p) for p in groups["benign"]]
        attacks += [as_request(p) for p in groups["malicious"]]
    return normal, attacks


def holdout_samples(path=HOLDOUT) -> tuple:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return [as_request(p) for p in data["normal"]], [as_request(p) for p in data["attacks"]]


def check(model, normal: list, attacks: list, threshold: float = DEFAULT_THRESHOLD) -> dict:
    """Which normal requests the detector blocks and which attacks it lets through."""
    def blocked(requests):
        scores = model.predict_proba(requests) if requests else []
        return [first_match(r) is not None or float(s) >= threshold
                for r, s in zip(requests, scores)]
    normal_blocked = [r for r, b in zip(normal, blocked(normal)) if b]
    attacks_missed = [r for r, b in zip(attacks, blocked(attacks)) if not b]
    return {"normal": len(normal), "normal_blocked": normal_blocked,
            "attacks": len(attacks), "attacks_missed": attacks_missed}


def _show(request: dict) -> str:
    return request["query"] or request["body"] or request["path"]


def report(name: str, result: dict) -> str:
    lines = [f"{name}: normal requests blocked {len(result['normal_blocked'])} of {result['normal']}, "
             f"attacks blocked {result['attacks'] - len(result['attacks_missed'])} of {result['attacks']}"]
    lines += [f"  normal but blocked: {_show(r)}" for r in result["normal_blocked"]]
    lines += [f"  attack let through: {_show(r)}" for r in result["attacks_missed"]]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--csic", nargs="?", const=CSIC_DIR, default=None, metavar="DIR",
                        help="also train on the CSIC 2010 training part")
    parser.add_argument("--threshold", type=float, default=DEFAULT_THRESHOLD)
    args = parser.parse_args()
    model = train(csic_dir=args.csic)
    print(report("sample payloads", check(model, *payload_samples(), args.threshold)))
    print(report("held-out requests", check(model, *holdout_samples(), args.threshold)))


if __name__ == "__main__":
    main()
