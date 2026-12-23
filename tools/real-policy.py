#!/usr/bin/env python3
"""Derive the *real services* conformance policy from the mock-based test policy.

Single source of truth: conformance/tests/testdata/policy.conformance.yaml. This script rewrites
only the environment-specific wiring (IdP endpoints, model ids) and writes the result to a
runtime directory that is then signed by conformance/tests/prepare_signed_policy.sh.

Rewritten fields
  spec.subjects.identitySources[type=oidc-bearer].issuer / .jwksUri / .audience
  spec.routing.providers[type=local].endpoint                (the real llama.cpp server)
  spec.routing.providers[type=local].models                  (the real GGUF model id)

Everything else – detectors, tool allowlists, RAG, web search, audit, integrity – stays byte
identical to the mock policy, so a criterion that passes here passes for the same reason.

Usage:
  tools/real-policy.py --src conformance/tests/testdata/policy.conformance.yaml \
      --out "$STATE/policy-src/policy.yaml" --issuer http://keycloak:8080/realms/aism \
      --model qwen2.5-0.5b-instruct [--print-diff]
"""
from __future__ import annotations

import argparse
import copy
import difflib
import pathlib
import sys

import yaml


def derive(src: dict, issuer: str, jwks: str, audience: str, model: str,
           inference: str) -> tuple[dict, list[str]]:
    doc = copy.deepcopy(src)
    spec = doc["spec"]
    notes: list[str] = []

    for src_entry in spec["subjects"]["identitySources"]:
        if src_entry.get("type") == "oidc-bearer":
            old = (src_entry.get("issuer"), src_entry.get("jwksUri"), src_entry.get("audience"))
            src_entry["issuer"] = issuer
            src_entry["jwksUri"] = jwks
            src_entry["audience"] = audience
            notes.append(f"oidc-bearer {src_entry['id']}: {old[0]} -> {issuer}")

    for prov in spec["routing"]["providers"]:
        if prov.get("type") == "local":
            prov["endpoint"] = inference
            prov["models"] = [model]
            notes.append(f"provider {prov['id']}: models={[model]} endpoint={inference}")

    return doc, notes


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--issuer", default="http://keycloak:8080/realms/aism")
    ap.add_argument("--jwks", default=None,
                    help="default: <issuer>/protocol/openid-connect/certs")
    ap.add_argument("--audience", default="aism-gateway")
    ap.add_argument("--model", default="qwen2.5-0.5b-instruct")
    ap.add_argument("--inference", default="http://llama-server:8080/v1")
    ap.add_argument("--print-diff", action="store_true")
    args = ap.parse_args(argv)

    src_path = pathlib.Path(args.src)
    raw = src_path.read_text(encoding="utf-8")
    src = yaml.safe_load(raw)
    jwks = args.jwks or (args.issuer.rstrip("/") + "/protocol/openid-connect/certs")

    doc, notes = derive(src, args.issuer.rstrip("/"), jwks, args.audience, args.model, args.inference)
    if args.print_diff:
        new = yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=100)
        for line in difflib.unified_diff(raw.splitlines(), new.splitlines(),
                                         fromfile=args.src, tofile=args.out, lineterm="", n=1):
            print(line)
    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=100),
                   encoding="utf-8")
    for n in notes:
        print("real-policy:", n)
    print(f"real-policy: wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())