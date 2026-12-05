from pathlib import Path

from proxy.suggest import BENIGN_PATH

ROOT = Path(__file__).resolve().parent.parent
BENIGN = BENIGN_PATH.relative_to(ROOT).as_posix()


def _lines(name):
    return (ROOT / name).read_text(encoding="utf-8").splitlines()


def test_the_image_contains_the_benign_samples_rule_suggestions_need():
    assert f"COPY {BENIGN} {BENIGN}" in _lines("Dockerfile")


def test_the_benign_samples_are_not_left_out_of_the_build_context():
    lines = _lines(".dockerignore")
    # A later "!" line brings the file back after the whole folder is ignored.
    assert lines.index(f"!{BENIGN}") > lines.index("tests")


def test_the_image_does_not_let_uvicorn_believe_forwarded_addresses():
    dockerfile = (Path(__file__).parent.parent / "Dockerfile").read_text(encoding="utf-8")
    assert '"--no-proxy-headers"' in dockerfile
