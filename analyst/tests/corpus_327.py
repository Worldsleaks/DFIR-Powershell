"""Generate deterministic synthetic REGF/SCCA and text fixtures; no real user data."""
import datetime as dt
import json
from pathlib import Path
import struct
import sys
import hashlib

STAMP="2026-01-02T03:04:05.000000Z"
FT=int((dt.datetime(2026,1,2,3,4,5,tzinfo=dt.timezone.utc)-dt.datetime(1601,1,1,tzinfo=dt.timezone.utc)).total_seconds())*10_000_000

def shim_blob():
    p=r"C:\Synthetic\test.exe".encode("utf-16-le")
    payload=struct.pack("<H",len(p))+p+struct.pack("<QI",FT,0)
    header=bytearray(48);struct.pack_into("<I",header,0,48);struct.pack_into("<I",header,36,1)
    return bytes(header)+struct.pack("<4sII",b"10ts",0,len(payload))+payload

class HiveFixture:
    def __init__(self):self.body=bytearray(32)
    def cell(self,data):
        n=(len(data)+4+7)//8*8;off=len(self.body)
        self.body.extend(struct.pack("<i",-n)+data+bytes(n-4-len(data)))
        return off
    def vk(self,name,typ,data):
        n=name.encode("ascii");v=bytearray(20+len(n));v[:2]=b"vk";struct.pack_into("<H",v,2,len(n));struct.pack_into("<I",v,12,typ);struct.pack_into("<H",v,16,1)
        if len(data)<=4:
            struct.pack_into("<I",v,4,0x80000000|len(data));v[8:8+len(data)]=data
        else:
            struct.pack_into("<II",v,4,len(data),self.cell(data))
        v[20:]=n;return self.cell(v)
    def key(self,name,children=(),values=()):
        n=name.encode("ascii");b=bytearray(76+len(n));b[:2]=b"nk";struct.pack_into("<H",b,2,32);struct.pack_into("<Q",b,4,FT)
        struct.pack_into("<I",b,20,len(children))
        if children:struct.pack_into("<I",b,28,self.cell(struct.pack("<2sH",b"li",len(children))+b"".join(struct.pack("<I",x) for x in children)))
        struct.pack_into("<I",b,36,len(values))
        if values:struct.pack_into("<I",b,40,self.cell(b"".join(struct.pack("<I",x) for x in values)))
        struct.pack_into("<H",b,72,len(n));b[76:]=n;return self.cell(b)
    def finish(self,root):
        size=((len(self.body)+8+4095)//4096)*4096;free=size-len(self.body)
        self.body.extend(struct.pack("<i",free)+bytes(free-4));self.body[:4]=b"hbin";struct.pack_into("<II",self.body,4,0,size)
        header=bytearray(4096);header[:4]=b"regf";struct.pack_into("<II",header,4,1,1);struct.pack_into("<II",header,20,1,5);struct.pack_into("<II",header,36,root,size)
        checksum=0
        for o in range(0,508,4):checksum^=struct.unpack_from("<I",header,o)[0]
        struct.pack_into("<I",header,508,checksum);return bytes(header+self.body)

def amcache():
    h=HiveFixture();file=h.key("synthetic",( ),(h.vk("LowerCaseLongPath",1,r"C:\Synthetic\test.exe".encode("utf-16-le")+b"\0\0"),))
    inventory=h.key("InventoryApplicationFile",(file,));return h.finish(h.key("Root",(inventory,)))

def system():
    h=HiveFixture();cache=h.key("AppCompatCache",(),(h.vk("AppCompatCache",3,shim_blob()),))
    session=h.key("Session Manager",(cache,));control=h.key("Control",(session,));current=h.key("ControlSet001",(control,))
    select=h.key("Select",(),(h.vk("Current",4,struct.pack("<I",1)),))
    return h.finish(h.key("ROOT",(current,select)))

def prefetch():
    b=bytearray(304);struct.pack_into("<I4s",b,0,26,b"SCCA");struct.pack_into("<I",b,12,len(b))
    name="CORPUS.EXE".encode("utf-16-le");b[16:16+len(name)]=name
    struct.pack_into("<I",b,84,304);struct.pack_into("<Q",b,128,FT);struct.pack_into("<I",b,208,3)
    return bytes(b)

def files():
    return {
        "Amcache.hve":amcache(),"SYSTEM-synthetic":system(),"Shimcache.bin":shim_blob(),"CORPUS.pf":prefetch(),
        "auth-legacy.txt":b"Jan  2 03:04:05 synthetic sshd[100]: Failed password for test from 192.0.2.7 port 1234 ssh2\n",
        "auth-rfc5424.txt":b'<34>1 2026-01-02T04:04:05+01:00 synthetic sshd 100 ID [example a="safe"] Failed password for test from 192.0.2.7 port 1234 ssh2\n',
        "postgresql.log":b"2026-01-02 03:04:05.000 UTC [100] ERROR: QUERY_MUST_NOT_BE_EXPORTED\n",
        "mongodb.log":b'{"t":{"$date":"2026-01-02T03:04:05.000Z"},"s":"W","msg":"NEVER_EXPORT_RAW"}\n',
    }

def main(out):
    root=Path(out);root.mkdir()
    manifest={}
    for name,data in sorted(files().items()):
        (root/name).write_bytes(data);manifest[name]={"sha256":hashlib.sha256(data).hexdigest(),"bytes":len(data)}
    (root/"manifest.json").write_text(json.dumps(manifest,sort_keys=True,indent=2)+"\n")
if __name__=="__main__":main(sys.argv[1])
