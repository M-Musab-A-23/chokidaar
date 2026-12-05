"""Print a short results table after the live tests."""
from collections import Counter


def pytest_terminal_summary(terminalreporter):
    passed, total = Counter(), Counter()
    for outcome in ("passed", "failed"):
        for report in terminalreporter.stats.get(outcome, []):
            live = dict(getattr(report, "user_properties", [])).get("live")
            if live:
                total[tuple(live)] += 1
                passed[tuple(live)] += outcome == "passed"
    if not total:
        return
    terminalreporter.section("live attack results")
    terminalreporter.write_line(f"{'attack type':<22}{'attacks blocked':>18}{'normal passed':>16}")
    for attack_type in dict.fromkeys(a for a, _ in total):
        cells = [f"{passed[attack_type, kind]}/{total[attack_type, kind]}"
                 for kind in ("malicious", "benign")]
        terminalreporter.write_line(f"{attack_type:<22}{cells[0]:>18}{cells[1]:>16}")
