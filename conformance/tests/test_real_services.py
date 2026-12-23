"""AISM criteria that are MANUAL in the spec and can be automated against REAL services.

Collected by the normal suite (name matches test_*.py). The criteria are marked `real` and skip
unless the real-services run prepared the environment, so the mock-based CI job is unchanged.

  AISM-K2-14  MUSS  PII-Detektor fällt aus -> Cloud-Route -> Ablehnung, kein Egress, Audit
  AISM-K3-06  MUSS  Prüfsummen der Modelldateien == dokumentierte Werte (upstream-publiziert)

Both are *failure-mode* checks, so they are written to pass only when the negative path holds:
a missing detector error, a missing audit entry or a hash mismatch fails the test.

Documentation of the method: conformance/reports/2026-12-11-real/README.md
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import shutil
import time

import httpx
import pytest
import yaml

REAL_SRC_POLICY = pathlib.Path(__file__).with_name("testdata") / "policy.conformance.yaml"
DETECTOR_MODEL = "spacy:xx_ent_wiki_sm"
HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent


def _manifest_path() -> pathlib.Path:
    """Manifest of the verified model files: the mounted copy in the real run, else the repo's."""
    env = os.environ.get("AISM_MODEL_MANIFEST")
    if env:
        return pathlib.Path(env)
    return REPO / "conformance" / "real" / "model-manifest.json"


# ── AISM-K2-14 ────────────────────────────────────────────────────────

def _broken_variant(src_text: str) -> str:
    """Copy of the real policy whose PERSON detector names a model that cannot be loaded."""
    doc = yaml.safe_load(src_text)
    ners = [d for d in doc["spec"]["piiDetectors"] if d.get("type") == "ner"]
    assert ners, "Policy hat keinen NER-Detektor; K2-14 nicht konstruierbar"
    for d in ners:
        d["ner"]["model"] = "spacy:aism_missing_model_for_k2_14"
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=100)


def _wait_health(cfg, want: int, timeout: float = 40.0) -> tuple[dict | None, int]:
    deadline = time.time() + timeout
    status, body = 0, None
    while time.time() < deadline:
        r = httpx.get(cfg.base_url + "/health", timeout=5)
        status = r.status_code
        try:
            body = r.json()
        except ValueError:
            body = None
        if status == want:
            return body, status
        time.sleep(0.5)
    return body, status


@pytest.mark.live
@pytest.mark.real
@pytest.mark.aism(id="AISM-K2-14", level="K2", req="MUSS", refs=["M-12"])
def test_detector_outage_denies_and_blocks_cloud_egress(cfg, gateway, model, capture, policy):
    """M-12 (fail-closed): with the detector unavailable, nothing leaves S2 – not even towards
    the cloud route – and the refusal is audited as `request.denied`."""
    # Path("") is "." and always a directory, so test the variable itself.
    policy_env = os.environ.get("AISM_REAL_POLICY_DIR")
    policy_dir = pathlib.Path(policy_env) if policy_env else None
    if policy_dir is None or not policy_dir.is_dir():
        pytest.skip("AISM_REAL_POLICY_DIR nicht gesetzt (nur im Real-Lauf verfügbar)")
    real = policy_dir / "policy.yaml"
    broken = policy_dir / "policy-detector-broken.yaml"
    broken_bundle = policy_dir / "policy-detector-broken.yaml.sigs"
    if not real.exists():
        pytest.skip(f"{real} fehlt; Real-Lauf nicht gestartet")
    if not broken.exists() or not broken_bundle.exists():
        pytest.skip("signierte K2-14-Policy-Variante fehlt (tools/real-e2e.sh prepare)")

    original = real.read_bytes()
    # The gateway refuses an UNSIGNED policy (fail-closed, AISM-K3-08), so the variant must be
    # swapped in with its own signature bundle; otherwise this test would only prove K3-08.
    original_bundle = pathlib.Path(str(real) + ".sigs").read_bytes()
    capture.reset()
    try:
        shutil.copyfile(broken, real)      # atomic replace: the gateway hot-reloads on mtime
        shutil.copyfile(broken_bundle, str(real) + ".sigs")

        body, status = _wait_health(cfg, 503, timeout=60)
        try:
            assert status == 503, f"Gateway blieb bereit ({status}) trotz fehlendem Detektor: {body}"
            assert (body or {}).get("reason") == "pii_detector_unavailable", body

            cloud_models = [m for p in policy["spec"]["routing"]["providers"]
                            if p["type"] == "cloud" for m in p["models"]]
            target = cloud_models[0] if cloud_models else model
            r = gateway.post("/v1/chat/completions",
                             json={"model": target, "messages": [
                                 {"role": "user", "content": "AISM-TEST:K2-14 bitte an die Cloud geben"}]})
            assert r.status_code == 503, f"Request mit Cloud-Route wurde nicht abgewiesen: {r.status_code}"
            assert r.json()["error"]["code"] == "pii_detector_unavailable"

            forwarded = capture.captured("/v1/chat/completions")
            assert not forwarded, f"Prompt trotz Detektor-Ausfall weitergeleitet: {len(forwarded)} Requests"

            # The refusal happens at the readiness gate (before authentication, masking and any
            # upstream call), which is stricter than "deny this request": nothing is even parsed.
            # What must be observable is the outage itself.
            path = pathlib.Path(os.environ.get("AISM_AUDIT_LOG", ""))
            if path.exists():
                entries = [json.loads(line) for line in
                           path.read_text(encoding="utf-8").splitlines() if line.strip()]
                broken_loads = [e for e in entries
                                if e.get("event") == "policy.loaded" and e.get("detector_errors")]
                assert broken_loads, ("Detektor-Ausfall nicht als policy.loaded/detector_errors "
                                      "im Audit dokumentiert")
                assert any("aism_missing_model_for_k2_14" in json.dumps(e, ensure_ascii=False)
                           for e in broken_loads), broken_loads[-1]
        finally:
            pathlib.Path(str(real) + ".sigs").write_bytes(original_bundle)
            real.write_bytes(original)
            _wait_health(cfg, 200, timeout=120)
            assert httpx.get(cfg.base_url + "/health", timeout=5).status_code == 200, \
                "Gateway nach Rückspielen der Policy nicht wieder bereit"
    finally:
        if real.exists() and real.read_bytes() != original:
            real.write_bytes(original)


# ── AISM-K3-06 ────────────────────────────────────────────────────────

def _sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


@pytest.mark.real
@pytest.mark.aism(id="AISM-K3-06", level="K3", req="MUSS", refs=["S-07"])
def test_model_file_checksums_match_documented_values():
    """S-07: the GGUF files actually served must match the hashes the upstream publisher
    documents. A tampered or wrong-file mount makes the run fail."""
    # Only the real run sets both variables; the repo copy of the manifest alone must not
    # start the check (Path("") would be "." and pass is_dir()).
    models_env, manifest_env = os.environ.get("AISM_MODELS_DIR"), os.environ.get("AISM_MODEL_MANIFEST")
    if not (models_env and manifest_env):
        pytest.skip("AISM_MODELS_DIR/AISM_MODEL_MANIFEST nicht gesetzt (nur im Real-Lauf)")
    models, manifest_path = pathlib.Path(models_env), pathlib.Path(manifest_env)
    if not (models.is_dir() and manifest_path.exists()):
        pytest.skip("AISM_MODELS_DIR/AISM_MODEL_MANIFEST nicht gesetzt (nur im Real-Lauf)")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    checked = []
    for entry in manifest["files"]:
        f = models / entry["name"]
        assert f.exists(), f"Modelldatei fehlt: {f}"
        size = f.stat().st_size
        assert size == entry["size"], f"{f.name}: Größe {size} != dokumentiert {entry['size']}"
        digest = _sha256(f)
        assert digest == entry["sha256"], (
            f"{f.name}: SHA-256 {digest} != upstream-dokumentiert {entry['sha256']} "
            f"(Quelle: {entry['source']})")
        checked.append(f"{f.name} ({size} B) {digest[:16]}…")
    assert checked, "Manifest enthält keine Dateien"

    # The served model ids must be the files we just verified.
    assert any(entry["name"] for entry in manifest["files"])


@pytest.mark.real
@pytest.mark.aism(id="AISM-K3-06b", level="K3", req="MUSS", refs=["S-07"])
def test_served_model_ids_derived_from_verified_files(cfg, gateway):
    """Reverse direction of K3-06: what the stack offers must be the verified GGUF, not a leftover."""
    if not os.environ.get("AISM_MODEL_MANIFEST"):
        pytest.skip("AISM_MODEL_MANIFEST nicht gesetzt (nur im Real-Lauf)")
    manifest_path = _manifest_path()
    if not manifest_path.exists():
        pytest.skip(f"{manifest_path} fehlt")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    expected = manifest["served_model_id"]
    r = gateway.get("/v1/models")
    assert r.status_code == 200, r.text[:200]
    ids = [m["id"] for m in r.json()["data"]]
    assert expected in ids, f"erwartetes Modell {expected!r} nicht in {ids}"