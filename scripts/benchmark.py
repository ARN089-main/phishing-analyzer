"""Run the analyzer across the sample emails and print simple accuracy numbers."""

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from phish_analyzer.scoring import analyze_file  # noqa: E402


def main() -> int:
    samples_dir = ROOT / "samples"
    labels_path = samples_dir / "labels.json"
    labels: dict[str, str] = json.loads(labels_path.read_text(encoding="utf-8"))

    print(f"{'Email file':36} {'Expected':12} {'Got':12} {'Score':>7} {'Time (ms)':>10}")
    print("-" * 82)

    exact_matches = 0
    times_ms: list[float] = []

    # Threat = MALICIOUS or SUSPICIOUS (flagged for an analyst)
    tp = fp = tn = fn = 0

    for filename, expected in labels.items():
        result = analyze_file(str(samples_dir / filename))
        got = result.verdict
        times_ms.append(result.elapsed_ms)
        if got == expected:
            exact_matches += 1

        expected_flagged = expected != "BENIGN"
        got_flagged = got != "BENIGN"
        if expected_flagged and got_flagged:
            tp += 1
        elif not expected_flagged and got_flagged:
            fp += 1
        elif not expected_flagged and not got_flagged:
            tn += 1
        else:
            fn += 1

        mark = "OK" if got == expected else "DIFF"
        print(f"{filename:36} {expected:12} {got:12} {result.score:>5}/100 {result.elapsed_ms:>9.2f}  [{mark}]")

    total = len(labels)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    fp_rate = fp / (fp + tn) if (fp + tn) else 0.0
    avg_ms = sum(times_ms) / len(times_ms) if times_ms else 0.0

    print("-" * 82)
    print(f"Exact verdict match: {exact_matches}/{total}")
    print(f"Flagged threat detection (MALICIOUS/SUSPICIOUS vs BENIGN):")
    print(f"  True positives:  {tp} | False negatives: {fn}")
    print(f"  True negatives:  {tn} | False positives: {fp}")
    print(f"  Precision:       {precision * 100:.1f}%")
    print(f"  Recall:          {recall * 100:.1f}%")
    print(f"  False positives: {fp_rate * 100:.1f}%")
    print(f"Average scan time: {avg_ms:.2f} ms per email")

    return 0 if exact_matches == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
