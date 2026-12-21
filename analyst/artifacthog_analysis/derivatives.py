"""Read-only validation of independently hash-recorded AI derivative folders."""
import hashlib
import os
from pathlib import Path
import re
from .evidence import open_directory_member, is_link, safe_name, HEX, strict_json
from .timeline import bounded_lines
from .ai_export import SCHEMA
MAX_FILES=20000
MAX_TOTAL=1024**3
MAX_CHECKSUMS=4*1024**2
MAX_CHUNK=8*1024**2
CHUNK=re.compile(r"(?:(acquisition_[0-9]{3})/)?(identity|processes|network|authentication|persistence|execution|software|system|web|indicators)_[0-9]{4,6}\.jsonl\Z")
AID=re.compile(r"a-[a-f0-9]{24}\Z")

class Derivatives:
    def __init__(self,root,expected):
        self.root=Path(root).absolute()
        if not self.root.is_dir() or is_link(self.root) or not HEX.fullmatch(expected):raise ValueError("trusted directory and external SHA256SUMS digest required")
        self.members={}
        sums=self._read("SHA256SUMS",MAX_CHECKSUMS)
        self.sha=hashlib.sha256(sums).hexdigest()
        if self.sha!=expected.lower():raise ValueError("checksum manifest digest mismatch")
        for line in sums.decode("ascii").splitlines():
            m=re.fullmatch(r"([a-fA-F0-9]{64})  (.+)",line)
            if not m:raise ValueError("invalid checksum row")
            sha,name=m.groups();safe_name(name)
            if name in self.members or name=="SHA256SUMS" or "INCOMPLETE" in name.split("/"):raise ValueError("duplicate or incomplete member")
            self.members[name]=sha.lower()
            if len(self.members)>MAX_FILES:raise ValueError("derivative file count cap")
        actual=set();total=0;directories=0
        for parent,dirs,files in os.walk(self.root,followlinks=False):
            for d in dirs:
                directories+=1
                if directories>MAX_FILES:raise ValueError("directory count cap")
                if is_link(Path(parent)/d):raise ValueError("directory link refused")
            for file in files:
                p=Path(parent)/file;name=p.relative_to(self.root).as_posix()
                if name=="SHA256SUMS":continue
                if is_link(p) or not p.is_file() or name not in self.members:raise ValueError("unexpected derivative entry")
                actual.add(name);total+=self.verify_member(name,MAX_TOTAL-total)
                if total>MAX_TOTAL or len(actual)>MAX_FILES:raise ValueError("derivative budget exceeded")
        if actual!=set(self.members):raise ValueError("incomplete derivative inventory")
    def _read(self,name,cap):
        with open_directory_member(self.root,name,cap) as f:
            data=f.read(cap+1)
        if len(data)>cap:raise ValueError("derivative size cap")
        return data
    def verify_member(self,name,cap=MAX_TOTAL):
        with open_directory_member(self.root,name,cap) as f:
            h=hashlib.sha256();n=0
            while block:=f.read(1024**2):
                n+=len(block)
                if n>cap:raise ValueError("member size cap")
                h.update(block)
        if h.hexdigest()!=self.members[name]:raise ValueError("derivative hash mismatch")
        return n
    def read(self,name,cap=MAX_CHUNK):
        if name not in self.members:raise ValueError("member not declared")
        data=self._read(name,cap)
        if hashlib.sha256(data).hexdigest()!=self.members[name]:raise ValueError("derivative member changed")
        return data
    def chunks(self):
        names=[n for n in sorted(self.members) if CHUNK.fullmatch(n)]
        if not names:raise ValueError("no AI-ready chunks")
        # A plain folder has no nested acquisition dirs; a bundle has only them.
        nested=any("/" in name for name in names)
        if nested and any("/" not in name for name in names):raise ValueError("ambiguous derivative layout")
        return names
    def records(self,name):
        rows=bounded_lines(self.read(name),limit=1024**2,total_limit=MAX_CHUNK)
        try:_,raw=next(rows)
        except StopIteration:raise ValueError("empty chunk")
        header=strict_json(raw)
        if not isinstance(header,dict) or header.get("schema")!=SCHEMA or header.get("record_kind")!="chunk_context" or not HEX.fullmatch(str(header.get("evidence_sha256",""))) or not HEX.fullmatch(str(header.get("manifest_sha256",""))):
            raise ValueError("invalid chunk context")
        if header.get("privacy")!="within-export pseudonyms (not guaranteed anonymous)":raise ValueError("only default pseudonymized exports accepted")
        host=header.get("host")
        if host is not None and not re.fullmatch(r"host-[a-f0-9]{20}",str(host)):raise ValueError("nonpseudonym host")
        if not re.fullmatch(r"[a-f0-9]{24}",str(header.get("export_id",""))):raise ValueError("invalid export identity")
        yield header
        for _,raw in rows:
            row=strict_json(raw)
            if not isinstance(row,dict) or row.get("schema")!=SCHEMA or row.get("record_kind") not in {"event","inventory","indicator_observation","web_access"}:raise ValueError("invalid AI-ready record")
            ref=row.get("evidence")
            if not isinstance(ref,dict) or not AID.fullmatch(str(ref.get("artifact_id",""))) or not HEX.fullmatch(str(ref.get("sha256",""))) or type(ref.get("record")) is not int or ref["record"]<1:raise ValueError("invalid source reference")
            yield row

def seal(root):
    from .ai_export import digest
    from .report import exclusive
    with exclusive(root/"SHA256SUMS") as f:
        for path in sorted(root.iterdir()):
            if path.name not in {"INCOMPLETE","SHA256SUMS"} and path.is_file():f.write(f"{digest(path)}  {path.name}\n")
    (root/"INCOMPLETE").unlink()
