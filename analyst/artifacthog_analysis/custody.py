"""Detached Ed25519 manifest signatures and native age X25519 archive encryption."""
import hashlib
import os
import re
import subprocess
import tempfile
from pathlib import Path
from .evidence import Evidence, safe_output, is_link, open_regular
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

def small_file(path,cap=16384):
    p=Path(path)
    if is_link(p) or not p.is_file():raise ValueError("provide a regular local file")
    with open_regular(p,cap=cap) as f:data=f.read(cap+1)
    if len(data)>cap:raise ValueError("key/signature file exceeds limit")
    return data

def sign(evidence,key,output,password=None):
    private=serialization.load_pem_private_key(small_file(key),password=password)
    if not isinstance(private,Ed25519PrivateKey):raise ValueError("Ed25519 private key required")
    sig=private.sign(evidence.manifest_bytes)
    dest=safe_output(output,evidence.path)
    fd=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as f:f.write(sig)

def verify_signature(evidence,key,signature):
    public=serialization.load_pem_public_key(small_file(key))
    if not isinstance(public,Ed25519PublicKey):raise ValueError("Ed25519 public key required")
    sig=small_file(signature,64)
    try:public.verify(sig,evidence.manifest_bytes)
    except InvalidSignature as exc:raise ValueError("manifest signature invalid") from exc
    return {"valid":True,"manifest_sha256":evidence.manifest_digest,
            "public_key_sha256":hashlib.sha256(public.public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)).hexdigest()}

def age_binary(path):
    p=Path(path).absolute()
    if is_link(p) or not p.is_file():raise ValueError("provide a trusted local age binary")
    return str(p)

def age_run(binary,args,source,dest):
    fd=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as f:
        try:r=subprocess.run([binary,*args],stdin=source,stdout=f,stderr=subprocess.DEVNULL,timeout=900,check=False)
        except subprocess.TimeoutExpired as exc:raise ValueError("age time limit exceeded") from exc
    if r.returncode:raise ValueError("age failed; input or key rejected")

def encrypt(evidence,age,recipient,output):
    if evidence.zip is None:raise ValueError("encryption requires a verified ZIP")
    if not re.fullmatch(r"age1[0-9a-z]{58}",recipient):raise ValueError("native age X25519 recipient required")
    dest=safe_output(output,evidence.path);binary=age_binary(age)
    with tempfile.TemporaryDirectory(prefix=".artifacthog-",dir=dest.parent) as tmp:
        target=Path(tmp)/"ciphertext.age"
        evidence.handle.seek(0)
        age_run(binary,["-r",recipient],evidence.handle,target)
        evidence.handle.seek(0)
        if hashlib.file_digest(evidence.handle,"sha256").hexdigest()!=evidence.info["input_sha256"].lower():
            raise ValueError("source changed during encryption")
        os.link(target,dest)  # Atomic, no overwrite. Same-filesystem private temporary directory.

def decrypt(source,age,identity,output,verifier,expected=None):
    src=Path(source).absolute();dest=safe_output(output,src);binary=age_binary(age)
    if is_link(src) or not src.is_file() or src.stat().st_size>66*1024**3:raise ValueError("invalid or oversized ciphertext")
    lines=[line.strip() for line in small_file(identity).decode("ascii").splitlines() if line.strip() and not line.startswith("#")]
    if len(lines)!=1 or not re.fullmatch(r"AGE-SECRET-KEY-1[0-9A-Z]{58}",lines[0]):raise ValueError("native age X25519 identity required")
    with tempfile.TemporaryDirectory(prefix=".artifacthog-",dir=dest.parent) as tmp:
        key=Path(tmp)/"identity.txt";fd=os.open(key,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w",encoding="ascii") as f:f.write(lines[0]+"\n")
        target=Path(tmp)/"plaintext.zip"
        with open_regular(src,cap=66*1024**3) as stream:age_run(binary,["-d","-i",str(key)],stream,target)
        with Evidence(target,verifier,expected) as e:
            if e.zip is None:raise ValueError("decrypted file is not a verified ZIP")
        os.link(target,dest)
