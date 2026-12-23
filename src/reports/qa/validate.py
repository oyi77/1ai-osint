#!/usr/bin/env python3
"""
1ai-osint · Report QA Gate runner.

Validates a rendered intelligence product (IIR / IB / IA) against
gate_rules.yaml. FBI/ICD 203 tradecraft rules are checked by regex
heuristics; ambiguous semantic checks are delegated to an optional
LLM reviewer hook (set QA_LLM_HOOK command in env; it receives the
report on stdin and must exit 0 = pass, printing JSON findings).

Usage:
    python validate.py --report reports/IA-2024-0001.md \
                       --vault cases/CASE-2024-0001/evidence \
                       [--rules gate_rules.yaml] [--json out.json]

Exit codes: 0 = pass, 1 = gate failure (errors), 2 = config error.
"""
import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Dict, List

try:
    import yaml
except ImportError:
    sys.exit("PyYAML required: pip install pyyaml")

# ---------------------------------------------------------------- front matter
FM_RE = re.compile(r"^---\n(.*?)\n---\n", re.DOTALL)

def parse_report(text: str):
    m = FM_RE.match(text)
    if not m:
        return {}, text
    try:
        meta = yaml.safe_load(m.group(1)) or {}
    except yaml.YAMLError as e:
        raise ValueError(f"bad front matter: {e}")
    return meta, text[m.end():]

def split_sentences(text: str):
    text = re.sub(r"\s+", " ", text)
    # crude but adequate: sentence = ends with . ! ? (not preceded by e.g. 'e.v.')
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+", text) if s.strip()]

# ---------------------------------------------------------------- checks
def _has_conf(sentence, terms):
    return any(t in sentence.upper() for t in terms)


def _has_likelihood(sentence, terms):
    low = sentence.lower()
    return any(t.lower() in low for t in terms)


def split_judgments(body: str):
    """Split on judgment headings so each ACH/alternatives block is checked alone."""
    parts = re.split(r"(?m)^(?=###\s*KJ-\d{3})", body)
    return [p.strip() for p in parts if "KJ-" in p]


class Gate:
    def __init__(self, rules_path: str, vault: str | None):
        self.cfg = yaml.safe_load(Path(rules_path).read_text())
        self.vault = Path(vault) if vault else None
        self.findings: List[Dict[str, str]] = []

    def log(self, rule, severity, msg):
        self.findings.append({"rule": rule, "severity": severity, "message": msg})
        mark = "FAIL" if severity == "error" else severity.upper()
        print(f"  [{mark}] {rule}: {msg}")

    # ---- evidence vault
    def load_vault(self):
        if not self.vault:
            return {}
        items = {}
        for meta_file in self.vault.glob("metadata/EV-*.json"):
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
            items[meta["uid"]] = meta
        return items

    # ---- individual rule implementations ----
    def check(self, rule, meta, body, product_type, vault_items):
        L = self.cfg["likelihood_terms"]
        C = self.cfg["confidence_terms"]
        ev_re = re.compile(self.cfg["evidence_ref_pattern"])
        sentences = split_sentences(body)
        blocks = split_judgments(body)

        if rule["check"] == "likelihood_present":
            if not self.cfg["product_types"][product_type].get("require_confidence", True):
                return
            for i, block in enumerate(blocks, 1):
                text = " ".join(block)
                if "KJ-" in text or re.search(r"\b(Judgment|Assessment)\b", text, re.I):
                    if not any(t.lower() in text.lower() for t in L):
                        self.log(rule["id"], rule["severity"],
                                 f"judgment {i} lacks standardized likelihood term: …{text[:120]}")
            if not blocks:
                self.log(rule["id"], rule["severity"], "no judgment blocks found")

        elif rule["check"] == "confidence_present_and_separated":
            if not self.cfg["product_types"][product_type].get("require_confidence", True):
                return
            for i, block in enumerate(blocks, 1):
                block_sentences = split_sentences(block)
                has_c = any(c in s.upper() for s in block_sentences for c in C)
                has_l = any(t.lower() in s.lower() for s in block_sentences for t in L)
                if has_c and not has_l:
                    self.log(rule["id"], rule["severity"], f"judgment {i} has confidence without likelihood")
                if has_c and has_l:
                    if any(_has_conf(s, C) and _has_likelihood(s, L) for s in block_sentences):
                        self.log(rule["id"], rule["severity"], f"judgment {i} combines likelihood and confidence in one sentence")

        elif rule["check"] == "no_percent_with_likelihood":
            for s in sentences:
                if re.search(r"\d+\s?%", s) and any(t.lower() in s.lower() for t in L):
                    self.log(rule["id"], rule["severity"], f"likelihood term + percentage in one sentence: …{s[:120]}")

        elif rule["check"] == "observed_claims_have_evidence":
            for match in re.finditer(r"(?m)^.*\[OBSERVED\].*$", body):
                line = match.group(0)
                if not ev_re.search(line):
                    self.log(rule["id"], rule["severity"], f"[OBSERVED] claim without evidence ref: …{line[:120]}")

        elif rule["check"] == "no_unresolved_placeholders":
            for m in re.finditer(r"\{\{[^}]+\}\}", body):
                self.log(rule["id"], rule["severity"], f"unresolved template placeholder {m.group(0)}")

        elif rule["check"] == "evidence_refs_resolve":
            used = set(re.findall(r"EV-([0-9a-fA-F]{8})", body))
            missing = [f"EV-{u}" for u in used if f"EV-{u}" not in vault_items]
            for uid in missing:
                self.log(rule["id"], rule["severity"], f"evidence ref {uid} does not resolve in vault")

        elif rule["check"] == "evidence_metadata_complete":
            for uid, meta_item in vault_items.items():
                if not meta_item.get("sha256") or not meta_item.get("collected_at"):
                    self.log(rule["id"], rule["severity"], f"vault item {uid} missing sha256 or collected_at")

        elif rule["check"] == "tear_line_integrity":
            if self.cfg["product_types"][product_type].get("require_tear_line"):
                if body.count("## Tear line") != 1 or body.count("## End tear line") != 1:
                    self.log(rule["id"], rule["severity"], "tear line markers missing or unbalanced")

        elif rule["check"] == "required_sections_nonstub":
            for sec in self.cfg["product_types"][product_type]["required_sections"]:
                if sec not in body:
                    self.log(rule["id"], rule["severity"], f"required section missing: {sec}")
                    continue
                chunk = body.split(sec, 1)[1]
                # Stop at the next top-level section, not at a sub-heading.
                start = chunk.find("\n## ")
                content = chunk[:start] if start != -1 else chunk
                first = content.strip()
                # A judgment heading is content when its block carries prose and ACH.
                if not first or (first.startswith("###") and not re.search(r"\[INFERENCE\]|\n\|\s*Evidence", content[:1200])):
                    self.log(rule["id"], rule["severity"], f"section is empty: {sec}")

        elif rule["check"] == "alternatives_section_present":
            if self.cfg["product_types"][product_type].get("require_confidence", True):
                if "Alternative explanations" not in body:
                    self.log(rule["id"], rule["severity"], "no alternative explanations / ACH content found")

        elif rule["check"] == "gaps_section_filled":
            for kw in ("GAPS", "LIMITATIONS"):
                if kw not in body.upper():
                    self.log(rule["id"], rule["severity"], f"'{kw}' content missing")

    # ---- main ----
    def run(self, report_path: Path):
        text = report_path.read_text(encoding="utf-8")
        meta, body = parse_report(text)
        product_type = meta.get("product_type")
        if product_type not in self.cfg["product_types"]:
            self.log("CONFIG", "error",
                     f"unknown product_type '{product_type}' "
                     f"(allowed: {list(self.cfg['product_types'])})")
        else:
            for fm in self.cfg["product_types"][product_type]["required_frontmatter"]:
                if fm not in meta:
                    self.log("STRUCT-000", "error", f"front matter missing '{fm}'")
            must = self.cfg["product_types"][product_type].get("unevaluated_flag_must_be")
            if must is not None and meta.get("evaluated") != must:
                self.log("STRUCT-006", "error",
                         f"'evaluated:' must be '{must}' for {product_type}")

        vault_items = self.load_vault()
        for rule in self.cfg["rules"]:
            if product_type in self.cfg["product_types"]:
                self.check(rule, meta, body, product_type, vault_items)

        # optional LLM semantic review hook
        hook = os.environ.get("QA_LLM_HOOK")
        if hook:
            r = subprocess.run(hook, shell=True, input=text, capture_output=True, text=True)
            if r.returncode != 0:
                self.log("ICD203-LLM", "error",
                         f"LLM reviewer flagged issues: {r.stdout[:200]}")
        return self.findings


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", required=True)
    ap.add_argument("--vault", help="path to case evidence vault")
    ap.add_argument("--rules", default=str(Path(__file__).parent / "gate_rules.yaml"))
    ap.add_argument("--json", dest="json_out")
    args = ap.parse_args()

    gate = Gate(args.rules, args.vault)
    findings = gate.run(Path(args.report))

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(findings, indent=2))
    errors = [f for f in findings if f["severity"] == "error"]
    print(f"\n{'✓ GATE PASSED' if not errors else f'✗ GATE FAILED — {len(errors)} error(s),'}"
          f" {len(findings) - len(errors)} warning(s)")
    sys.exit(1 if errors else 0)

if __name__ == "__main__":
    main()
