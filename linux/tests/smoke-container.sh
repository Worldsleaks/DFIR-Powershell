#!/usr/bin/env bash
# Run only against an isolated, unprivileged test container, never the CI host.
set -euo pipefail
image="$1"
binary=$(realpath "$2")
verifier=$(realpath "$3")
out=$(mktemp -d)
trap 'sudo rm -rf -- "$out"' EXIT
chmod 0777 "$out"
chmod +x "$binary"
docker pull "$image"
set +e
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --pids-limit 128 --memory 256m \
  --user 65534:65534 -v "$binary:/artifacthog:ro" -v "$out:/evidence:rw" \
  "$image" /artifacthog --out /evidence --case-id CI-SYNTHETIC --skip-logs --include-socket-owners \
  --max-artifact-mib 2 --max-total-mib 32 --timeout 5s
rc=$?
set -e
if [ "$rc" -ne 0 ] && [ "$rc" -ne 2 ]; then
  echo "Acquisition returned fatal status $rc"; exit 1
fi
# Check the actual evidence, but do not upload acquired container artifacts.
sudo python3 - "$out" <<'PY'
import csv
import hashlib
import json
import pathlib
import sys
import zipfile

base = pathlib.Path(sys.argv[1])
dirs = [p for p in base.glob("DFIR-*") if p.is_dir()]
assert len(dirs) == 1, dirs
root = dirs[0]
assert root.stat().st_mode & 0o777 == 0o700
meta = json.loads((root / "acquisition.json").read_text())
assert meta["Platform"] == "Linux"
assert meta["EvidenceSchemaVersion"] == "1.0.0"
assert meta["CaseId"] == "CI-SYNTHETIC"
assert meta["EffectiveUID"] == 65534
assert meta["Options"]["IncludeSocketOwners"]
assert meta["Options"]["SkipLogs"] and not meta["Options"]["IncludeCommandLines"]
manifest = list(csv.DictReader((root / "manifest.sha256.csv").open()))
assert manifest
actual = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
assert actual == {r["Path"] for r in manifest} | {"manifest.sha256.csv"}
for entry in manifest:
    p = root / entry["Path"]
    assert p.stat().st_mode & 0o777 == 0o600
    assert p.stat().st_size == int(entry["Bytes"])
    assert hashlib.sha256(p.read_bytes()).hexdigest() == entry["SHA256"]
catalog = json.loads((root / "artifact-catalog.json").read_text())
assert catalog["schema"] == "artifacthog.artifact_catalog/1"
assert {r["path"] for r in catalog["artifacts"]} == {r["Path"] for r in manifest} - {"artifact-catalog.json"}
for row in catalog["artifacts"]:
    assert row["review_required"] and row["sha256"] == hashlib.sha256((root / row["path"]).read_bytes()).hexdigest()
processes = [json.loads(line) for line in (root / "system/processes.jsonl").read_text().splitlines()]
assert processes and all("pid" in p and "command_line" not in p for p in processes)
statuses = list(csv.DictReader((root / "acquisition-status.csv").open()))
assert any(r["Artifact"] == "network/socket-owners.jsonl" for r in statuses)
assert statuses and any(r["Status"] == "Collected" for r in statuses)
assert any(r["Artifact"] == "logs/journal.jsonl" and r["Status"] == "Skipped" for r in statuses)
archive = pathlib.Path(str(root) + ".zip")
digest = pathlib.Path(str(archive) + ".sha256").read_text().split()[0]
assert hashlib.sha256(archive.read_bytes()).hexdigest() == digest
with zipfile.ZipFile(archive) as z:
    assert z.testzip() is None
    assert set(z.namelist()) == actual
    for p in actual:
        assert hashlib.sha256(z.read(p)).digest() == hashlib.sha256((root / p).read_bytes()).digest()
print("Container acquisition, manifest and ZIP verified")
PY

# Use the independent verifier against copies owned by the synthetic container
# UID, not against the host. Execute at the same unprivileged UID.
install -m 0755 "$verifier" "$out/verify-smoke"
shopt -s nullglob
archives=("$out"/DFIR-*.zip)
[ "${#archives[@]}" -eq 1 ]
archive="${archives[0]}"
actual=$(sudo -u '#65534' "$out/verify-smoke" --json "$archive")
python3 -c 'import json,sys;r=json.loads(sys.argv[1]);assert r["verified"] and r["status_validated"]' "$actual"
directory="${archive%.zip}"
actual=$(sudo -u '#65534' "$out/verify-smoke" --json "$directory")
python3 -c 'import json,sys;r=json.loads(sys.argv[1]);assert r["verified"] and r["status_validated"]' "$actual"
