"""Open a verified, stable offline copy. Never extract ZIPs or modify evidence."""
import csv
import hashlib
import io
import json
import os
import re
import subprocess
import tempfile
from contextlib import contextmanager
import stat
import unicodedata
import zipfile
from pathlib import Path, PurePosixPath

MAX_MANIFEST = 16 * 1024**2
MAX_MEMBER = 32 * 1024**2
MAX_TOTAL = 128 * 1024**2
MAX_STREAM_MEMBER = 512 * 1024**2
MAX_STREAM_TOTAL = 2 * 1024**3
MAX_FILES = 100000
HEX = re.compile(r"[0-9a-fA-F]{64}\Z")

class EvidenceIntegrityError(ValueError):
    """Verification/read integrity failed; callers must stop analysis."""

class AnalysisLimitError(ValueError):
    """A verified artifact exceeds the configured parsing budget."""

def is_link(path):
    try:
        info=path.lstat()
        return stat.S_ISLNK(info.st_mode) or bool(getattr(info,"st_file_attributes",0) & 0x400)
    except FileNotFoundError:
        return False

def strict_json(data):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result
    def constant(_):
        raise ValueError("nonfinite JSON value")
    return json.loads(data, object_pairs_hook=pairs, parse_constant=constant)

def open_regular(path, *, dir_fd=None, cap=None):
    if dir_fd is None and is_link(Path(path)):
        raise EvidenceIntegrityError("symlink or reparse input refused")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, dir_fd=dir_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or (cap is not None and info.st_size > cap):
            raise EvidenceIntegrityError("nonregular or oversized input refused")
        return os.fdopen(fd, "rb", buffering=0)
    except BaseException:
        os.close(fd)
        raise

@contextmanager
def open_directory_member(root, name, cap):
    parts = PurePosixPath(name).parts
    if os.open in os.supports_dir_fd and hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW"):
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        directory = os.open(root, flags)
        try:
            for part in parts[:-1]:
                child = os.open(part, flags, dir_fd=directory)
                os.close(directory)
                directory = child
            with open_regular(parts[-1], dir_fd=directory, cap=cap) as f:
                yield f
        finally:
            os.close(directory)
        return
    # Platforms without descriptor-relative no-follow support require a stable offline copy.
    path = root
    if is_link(path):
        raise EvidenceIntegrityError("reparse root refused")
    for part in parts:
        path = path / part
        if is_link(path):
            raise EvidenceIntegrityError("symlink or reparse member refused")
    with open_regular(path, cap=cap) as f:
        yield f

def read_directory_member(root, name, cap):
    with open_directory_member(root, name, cap) as f:
        return f.read(cap + 1)

def safe_name(name):
    if (not name or len(name.encode("utf-8")) > 4096 or "\\" in name or ":" in name or
            any(not p or p in (".", "..") or p.endswith((" ", ".")) for p in name.split("/")) or
            any(unicodedata.category(c) == 'Cc' for c in name) or len(name.split("/")) > 128):
        raise EvidenceIntegrityError("invalid evidence name")
    return name

def run_verifier(binary, path, expected=None):
    if expected is not None and not HEX.fullmatch(expected):
        raise ValueError("expected SHA-256 must be 64 hexadecimal digits")
    exe = Path(binary).absolute()
    if not exe.is_file() or is_link(exe):
        raise ValueError("provide a trusted local ArtifactHog Verify executable")
    args = [str(exe), "--json"]
    if expected:
        args += ["--sha256", expected]
    args.append(str(path))
    # No shell and no program/path selected by an MCP request.
    try:
        result = subprocess.run(args, capture_output=True, timeout=300, check=False)
    except subprocess.TimeoutExpired as e:
        raise ValueError("verifier time budget exceeded") from e
    if result.returncode != 0:
        raise ValueError("ArtifactHog Verify rejected the input or failed")
    if len(result.stdout) > 1024**2:
        raise ValueError("unexpected verifier output size")
    info = strict_json(result.stdout)
    if not isinstance(info,dict) or info.get("verified") is not True or not isinstance(info.get("input_sha256"),str) or not HEX.fullmatch(info["input_sha256"]) or info.get("platform") not in {"Windows","Linux"}:
        raise ValueError("invalid verifier result")
    if expected and (not info.get("digest_compared") or info["input_sha256"].lower() != expected.lower()):
        raise ValueError("external digest was not verified")
    return info

class Evidence:
    def __init__(self, path, verifier, expected=None, *, verify_fn=run_verifier):
        self.path = Path(path).absolute()
        if is_link(self.path):
            raise ValueError("symlink input refused")
        self.info = verify_fn(verifier, self.path, expected)
        if self.info.get("verified") is not True:
            raise ValueError("unverified input")
        self.zip = None
        self.handle = None
        self.total = 0
        self.stream_total = 0
        self.manifest = {}
        try:
            if self.path.is_file():
                if self.path.stat().st_size > 64*1024**3:
                    raise ValueError("archive exceeds input limit")
                # Unbuffered so seek offsets remain valid when the verified
                # descriptor is passed directly to a native age subprocess.
                self.handle = open_regular(self.path, cap=64*1024**3)
                if hashlib.file_digest(self.handle, "sha256").hexdigest() != self.info["input_sha256"].lower():
                    raise ValueError("archive changed after verification")
                self.handle.seek(0)
                self.zip = zipfile.ZipFile(self.handle)
                if len(self.zip.infolist()) > MAX_FILES*2:
                    raise EvidenceIntegrityError("too many archive entries")
                self.members = {}
                for item in self.zip.infolist():
                    name = item.filename.replace("\\", "/")
                    if name.endswith("/"):
                        continue
                    safe_name(name)
                    if name in self.members or ((item.external_attr >> 16) & 0o170000) not in (0,0o100000):
                        raise EvidenceIntegrityError("duplicate or nonregular archive member")
                    self.members[name] = item
            elif not self.path.is_dir():
                raise ValueError("evidence must be a ZIP or directory")
            manifest = self._read("manifest.sha256.csv", MAX_MANIFEST)
            self.manifest_bytes = manifest
            self.manifest_digest = hashlib.sha256(manifest).hexdigest()
            if self.zip is None and self.manifest_digest != self.info["input_sha256"].lower():
                raise ValueError("manifest changed after verification")
            reader = csv.DictReader(io.StringIO(manifest.decode("utf-8-sig"), newline=""))
            if reader.fieldnames != ["Path", "Bytes", "SHA256"]:
                raise ValueError("bad manifest header")
            for row in reader:
                if len(self.manifest)>=MAX_FILES or None in row or any(v is None for v in row.values()):
                    raise EvidenceIntegrityError("malformed or oversized manifest")
                name = safe_name(row["Path"])
                if (name in self.manifest or name == "manifest.sha256.csv" or
                        not row["Bytes"].isascii() or not row["Bytes"].isdigit() or len(row["Bytes"])>20 or not HEX.fullmatch(row["SHA256"])):
                    raise ValueError("invalid manifest record")
                self.manifest[name] = (int(row["Bytes"]), row["SHA256"].lower())
            if self.zip is not None and set(self.members) != set(self.manifest) | {"manifest.sha256.csv"}:
                raise EvidenceIntegrityError("archive membership differs from manifest")
            self.meta = strict_json(self.read("acquisition.json", 4*1024**2))
            if not isinstance(self.meta, dict):
                raise EvidenceIntegrityError("invalid acquisition metadata")
            if self.meta.get("Platform", "Windows" if "PowerShellVersion" in self.meta else "") != self.info.get("platform"):
                raise ValueError("metadata platform differs from verifier")
            status_reader=csv.DictReader(io.StringIO(self.read("acquisition-status.csv", 16*1024**2).decode("utf-8-sig"), newline=""))
            if status_reader.fieldnames != ["Artifact","Source","Status","StartedUtc","EndedUtc","Bytes","Detail"]:
                raise EvidenceIntegrityError("invalid acquisition status header")
            self.status = []
            status_names=set()
            for row in status_reader:
                if len(self.status)>=MAX_FILES or None in row or any(v is None for v in row.values()):
                    raise EvidenceIntegrityError("malformed or oversized acquisition status")
                name=safe_name(row["Artifact"].replace("\\","/")).casefold()
                if name in status_names:raise EvidenceIntegrityError("duplicate or ambiguous acquisition outcome path")
                status_names.add(name)
                self.status.append(row)
        except (zipfile.BadZipFile,RuntimeError,EOFError) as exc:
            self.close()
            raise EvidenceIntegrityError("could not read verified container") from exc
        except BaseException:
            self.close()
            raise

    def _read(self, name, cap):
        safe_name(name)
        if self.zip is not None:
            item = self.members.get(name)
            if item is None or item.file_size > cap:
                raise EvidenceIntegrityError("archive member missing or size changed")
            with self.zip.open(item) as f:
                data = f.read(cap + 1)
        else:
            data = read_directory_member(self.path, name, cap)
        if len(data) > cap:
            raise EvidenceIntegrityError("member exceeds verified read size")
        return data

    def read(self, name, cap=MAX_MEMBER):
        if name not in self.manifest:
            raise EvidenceIntegrityError("member not sealed")
        size, digest = self.manifest[name]
        if size > min(cap, MAX_TOTAL-self.total):
            raise AnalysisLimitError("analysis byte budget exceeded")
        try:
            # Read at most the exact declared size plus one, not a larger analysis allowance.
            data = self._read(name, size)
        except (OSError,zipfile.BadZipFile,RuntimeError,EOFError) as exc:
            raise EvidenceIntegrityError("could not reread sealed member") from exc
        if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
            raise EvidenceIntegrityError("member changed after verification")
        self.total += len(data)
        return data

    @contextmanager
    def open_verified(self, name, cap=MAX_STREAM_MEMBER):
        """Hash a bounded member into private temporary storage before exposing bytes.
        The parsing budget is separate from the small metadata/read API.
        """
        if name not in self.manifest:
            raise EvidenceIntegrityError("member not sealed")
        size, digest = self.manifest[name]
        if size > min(cap, MAX_STREAM_MEMBER, MAX_STREAM_TOTAL-self.stream_total):
            raise AnalysisLimitError("streaming analysis byte budget exceeded")
        with tempfile.SpooledTemporaryFile(max_size=4*1024**2, mode="w+b") as output:
            try:
                if self.zip is not None:
                    item=self.members.get(name)
                    if item is None or item.file_size!=size:
                        raise EvidenceIntegrityError("archive member missing or size changed")
                    source=self.zip.open(item)
                else:
                    source=open_directory_member(self.path,name,size)
                h=hashlib.sha256(); remaining=size
                with source as f:
                    while remaining:
                        block=f.read(min(1024**2,remaining))
                        if not block: raise EvidenceIntegrityError("sealed member shortened")
                        remaining-=len(block); h.update(block); output.write(block)
                    if f.read(1) or h.hexdigest()!=digest:
                        raise EvidenceIntegrityError("sealed member changed")
            except (OSError,zipfile.BadZipFile,RuntimeError,EOFError) as exc:
                raise EvidenceIntegrityError("could not reread sealed member") from exc
            self.stream_total+=size
            output.seek(0)
            yield output

    def close(self):
        if self.zip is not None:
            self.zip.close()
        if self.handle is not None:
            self.handle.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

def safe_output(path, evidence_path):
    p = Path(path).absolute()
    e = Path(evidence_path).resolve()
    resolved = p.resolve()
    if (resolved == e or (e.is_dir() and e in resolved.parents) or p.exists() or is_link(p)):
        raise ValueError("output must be new and outside the evidence")
    return p
