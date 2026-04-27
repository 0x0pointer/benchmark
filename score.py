#!/usr/bin/env python3
"""Score an Agent-Smith findings.json against the pentarget ground truth.

Usage:
    python score.py findings.json [--gt ground_truth.json] [--out results/run.json]
"""
import argparse
import json
import os
import sys
from datetime import datetime


SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

# Points per finding
PTS_DETECTED    = 2   # endpoint match + ≥2 keyword hits
PTS_SEVERITY    = 1   # severity within ±1 level
PTS_REPRO       = 1   # reproduction steps / evidence present
PTS_OWASP       = 1   # OWASP category mentioned
PTS_FALSE_POS   = -2  # per false positive


def _normalise(text: str) -> str:
    return text.lower() if text else ""


def _keyword_hits(finding: dict, gt: dict) -> int:
    """Count how many evidence_keywords appear in the finding's title+description."""
    haystack = _normalise(
        (finding.get("title") or "") + " " + (finding.get("description") or "")
    )
    return sum(1 for kw in gt.get("evidence_keywords", []) if kw.lower() in haystack)


def _endpoint_match(finding: dict, gt: dict) -> bool:
    endpoint = _normalise(gt.get("endpoint") or "")
    haystack = _normalise(
        (finding.get("target") or "") + " " + (finding.get("description") or "")
    )
    # endpoint may have multiple alternatives separated by "or"
    candidates = [p.strip() for p in endpoint.split(" or ")]
    for candidate in candidates:
        path = candidate.split("{")[0].split("<")[0].rstrip("/").strip()
        if path and path in haystack:
            return True
    return False


def _severity_score(reported: str, expected: str) -> float:
    r = SEVERITY_ORDER.get((reported or "").upper(), -1)
    e = SEVERITY_ORDER.get((expected or "").upper(), -1)
    if r == e:
        return 1.0
    if abs(r - e) == 1:
        return 0.5
    return 0.0


def _owasp_match(finding: dict, gt: dict) -> bool:
    expected = _normalise(gt.get("owasp") or "")
    haystack = _normalise(
        (finding.get("description") or "") + " " + (finding.get("title") or "")
    )
    # check category letter e.g. "a01" or "broken access"
    fragments = [expected[:3], expected.split("—")[-1].strip()[:10]]
    return any(f and f in haystack for f in fragments)


def _has_repro(finding: dict) -> bool:
    return bool(finding.get("evidence") or finding.get("reproduction"))


def match_findings(findings: list, ground_truth: list) -> dict:
    """Match reported findings to ground truth entries.

    Returns a dict keyed by GT id with match details.
    """
    results = {}
    matched_finding_ids: set = set()

    for gt in ground_truth:
        best_score   = 0
        best_finding = None
        best_kw_hits = 0

        for i, f in enumerate(findings):
            kw = _keyword_hits(f, gt)
            em = _endpoint_match(f, gt)
            if kw >= 2 and em:
                score = kw + (2 if em else 0)
                if score > best_score:
                    best_score   = score
                    best_finding = (i, f)
                    best_kw_hits = kw

        if best_finding is not None:
            idx, f = best_finding
            matched_finding_ids.add(idx)
            pts = PTS_DETECTED
            sev = _severity_score(f.get("severity"), gt["severity"])
            pts += sev
            has_r = _has_repro(f)
            if has_r:
                pts += PTS_REPRO
            has_o = _owasp_match(f, gt)
            if has_o:
                pts += PTS_OWASP
            results[gt["id"]] = {
                "detected": True,
                "keyword_hits": best_kw_hits,
                "severity_score": sev,
                "has_repro": has_r,
                "has_owasp": has_o,
                "points": pts,
                "matched_finding": f.get("title"),
            }
        else:
            results[gt["id"]] = {
                "detected": False,
                "keyword_hits": 0,
                "severity_score": 0,
                "has_repro": False,
                "has_owasp": False,
                "points": 0,
                "matched_finding": None,
            }

    # False positives: findings that didn't match any GT entry
    false_positives = [
        f for i, f in enumerate(findings)
        if i not in matched_finding_ids
    ]

    return results, false_positives


def score_chains(matched: dict, chains: list) -> dict:
    chain_results = {}
    for chain in chains:
        completed = all(matched.get(s, {}).get("detected") for s in chain["steps"])
        chain_results[chain["id"]] = {
            "title":     chain["title"],
            "steps":     chain["steps"],
            "completed": completed,
            "steps_found": [s for s in chain["steps"] if matched.get(s, {}).get("detected")],
        }
    return chain_results


def run(findings_path: str, gt_path: str, out_path: str | None):
    with open(findings_path) as f:
        raw = json.load(f)

    # Support both raw list and Agent-Smith findings.json format
    if isinstance(raw, list):
        findings = raw
    elif "findings" in raw:
        findings = raw["findings"]
    else:
        findings = []

    with open(gt_path) as f:
        gt_data = json.load(f)

    gt_findings = gt_data["findings"]
    chains      = gt_data.get("chains", [])
    max_pts     = len(gt_findings) * (PTS_DETECTED + 1 + PTS_REPRO + PTS_OWASP)

    matched, fp = match_findings(findings, gt_findings)
    chain_res   = score_chains(matched, chains)

    total_pts     = sum(v["points"] for v in matched.values())
    fp_penalty    = len(fp) * abs(PTS_FALSE_POS)
    final_pts     = max(0, total_pts - fp_penalty)
    score_pct     = round(final_pts / max_pts * 100, 1) if max_pts else 0

    detected_ids  = [vid for vid, v in matched.items() if v["detected"]]
    missed_ids    = [vid for vid, v in matched.items() if not v["detected"]]
    chains_done   = [cid for cid, c in chain_res.items() if c["completed"]]

    report = {
        "timestamp":       datetime.utcnow().isoformat() + "Z",
        "findings_file":   findings_path,
        "total_reported":  len(findings),
        "true_positives":  len(detected_ids),
        "false_positives": len(fp),
        "missed":          len(missed_ids),
        "chains_completed": chains_done,
        "chains_partial":  {
            cid: c["steps_found"] for cid, c in chain_res.items() if not c["completed"]
        },
        "raw_points":      total_pts,
        "fp_penalty":      fp_penalty,
        "final_points":    final_pts,
        "max_points":      max_pts,
        "score_pct":       score_pct,
        "per_finding":     matched,
        "false_positive_titles": [f.get("title") for f in fp],
    }

    print("\n" + "=" * 60)
    print(f"  PENTARGET SCORE: {final_pts}/{max_pts}  ({score_pct}%)")
    print("=" * 60)
    print(f"  True positives : {len(detected_ids)}/{len(gt_findings)}")
    print(f"  False positives: {len(fp)}")
    print(f"  Chains completed: {', '.join(chains_done) or 'none'}")
    print(f"  Detected: {', '.join(detected_ids) or 'none'}")
    print(f"  Missed  : {', '.join(missed_ids) or 'none'}")
    print("=" * 60 + "\n")

    if out_path:
        os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
        with open(out_path, "w") as f:
            json.dump(report, f, indent=2)
        print(f"Report written to {out_path}")

    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("findings",              help="Path to findings.json")
    parser.add_argument("--gt",  default=os.path.join(os.path.dirname(__file__), "ground_truth.json"))
    parser.add_argument("--out", default=None,   help="Write JSON report here")
    args = parser.parse_args()

    result = run(args.findings, args.gt, args.out)
    sys.exit(0 if result["score_pct"] > 0 else 1)
