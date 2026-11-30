"""Print current known-answer detector precision, recall, and false positives."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from tests.corpus.harness import CORPUS_ROOT, DETECTORS, baseline_payload, evaluate_corpus, metrics


def main() -> None:
    """Measure the corpus and optionally write a deliberate ratchet update."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=CORPUS_ROOT, help="corpus directory")
    parser.add_argument(
        "--update-baseline",
        action="store_true",
        help="replace baseline.json with today's measured values after reviewing the table",
    )
    args = parser.parse_args()
    cases = evaluate_corpus(args.root)
    report = metrics(cases)

    print(f"Known-answer corpus: {len(cases)} cases")
    print("| Detector | TP | FP | FN | Precision | Recall | Benign FP |")
    print("| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
    for detector in DETECTORS:
        row = report[detector]
        print(
            f"| {detector} | {row['tp']} | {row['fp']} | {row['fn']} | "
            f"{row['precision']:.3f} | {row['recall']:.3f} | {row['benign_fp']} |"
        )

    for case in cases:
        for detector in DETECTORS:
            missed = sorted(case.expected[detector] - case.observed[detector])
            extra = sorted(case.observed[detector] - case.expected[detector])
            if missed or extra:
                print(f"{case.case_id} / {detector}: FN={missed} FP={extra}")

    if args.update_baseline:
        path = args.root / "baseline.json"
        path.write_text(
            json.dumps(baseline_payload(cases, args.root), indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(f"Updated {path}")


if __name__ == "__main__":
    main()
