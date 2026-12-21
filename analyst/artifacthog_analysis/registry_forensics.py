"""Read-only, bounded REGF key/value reader scoped to Amcache and Shimcache.

No transaction replay or deleted cells. A dirty hive is rejected. File offsets
are physical offsets in the supplied hive, never interpreted as execution time.
"""
import re
import struct
from .native_windows import u16,u32,u64,filetime,safe_text,rec,MAX_INPUT
from .evidence import AnalysisLimitError

MAX_KEYS=200000
MAX_VALUE=32*1024**2
class Hive:
    def __init__(self,stream):
        self.b=stream.read(MAX_INPUT+1)
        b=self.b
        if len(b)>MAX_INPUT:raise AnalysisLimitError("hive cap")
        if len(b)<8192 or b[:4]!=b"regf" or u32(b,4)!=u32(b,8) or u32(b,20)!=1 or u32(b,24)<3:raise ValueError("unsupported or dirty REGF hive")
        checksum=0
        for off in range(0,508,4):checksum^=u32(b,off)
        checksum=1 if checksum==0 else 0xfffffffe if checksum==0xffffffff else checksum
        if checksum!=u32(b,508):raise ValueError("REGF header checksum mismatch")
        end=4096+u32(b,40)
        if end>len(b) or end<8192:raise ValueError("invalid hive range")
        self.cells={};pos=4096
        # Index real allocated cells inside valid hbins; never follow arbitrary offsets.
        while pos<end:
            if pos+32>end or b[pos:pos+4]!=b"hbin" or u32(b,pos+4)!=pos-4096:raise ValueError("invalid hive bin")
            size=u32(b,pos+8)
            if size<4096 or size%4096 or pos+size>end:raise ValueError("invalid hbin size")
            cell=pos+32
            while cell<pos+size:
                length=struct.unpack_from("<i",b,cell)[0];n=abs(length)
                if n<8 or n%8 or cell+n>pos+size:raise ValueError("invalid hive cell size")
                if length<0:
                    if len(self.cells)>=1000000:raise AnalysisLimitError("hive cell cap")
                    self.cells[cell-4096]=(cell+4,cell+n)
                cell+=n
            pos+=size
        self.root=u32(b,36)
    def cell(self,off,signature=None):
        p,q=self.cells.get(off,(0,0))
        if not p or q-p<2:raise ValueError("invalid allocated cell reference")
        data=memoryview(self.b)[p:q]
        if signature and data[:2]!=signature:raise ValueError("unexpected cell signature")
        return data,p
    def key(self,off):
        b,p=self.cell(off,b"nk")
        if len(b)<76 or 76+u16(b,72)>len(b):raise ValueError("invalid nk")
        name=bytes(b[76:76+u16(b,72)]).decode("latin1" if u16(b,2)&32 else "utf-16-le")
        return b,p,safe_text(name,1024)
    def children(self,off):
        b,_,_=self.key(off);declared=u32(b,20)
        if declared==0:return []
        if declared>MAX_KEYS:raise AnalysisLimitError("subkey cap")
        result=[];seen=set()
        def visit(ref,depth):
            if depth>16 or ref in seen or len(seen)>=MAX_KEYS:raise ValueError("invalid/cyclic subkey list")
            seen.add(ref);x,_=self.cell(ref)
            if len(x)<4:raise ValueError("short subkey list")
            sig=bytes(x[:2]);n=u16(x,2);stride=8 if sig in (b"lh",b"lf") else 4
            if sig not in (b"ri",b"li",b"lf",b"lh") or 4+n*stride>len(x):raise ValueError("invalid subkey list")
            for i in range(n):
                item=u32(x,4+i*stride)
                if sig==b"ri":visit(item,depth+1)
                else:
                    if len(result)>=declared:raise ValueError("subkey count mismatch")
                    result.append(item)
        visit(u32(b,28),0)
        if len(result)!=declared or len(set(result))!=declared:raise ValueError("subkey count mismatch")
        return result
    def child(self,off,name):
        matches=[k for k in self.children(off) if self.key(k)[2].casefold()==name.casefold()]
        if len(matches)!=1:raise ValueError("missing or ambiguous hive key")
        return matches[0]
    def path(self,keys):
        off=self.root
        for name in keys:off=self.child(off,name)
        return off
    def values(self,off,names):
        b,_,_=self.key(off);n=u32(b,36)
        if not n:return {}
        if n>10000:raise AnalysisLimitError("value count cap")
        entries,_=self.cell(u32(b,40))
        if n*4>len(entries):raise ValueError("invalid values list")
        out={}
        for i in range(n):
            v,p=self.cell(u32(entries,i*4),b"vk")
            if len(v)<20 or 20+u16(v,2)>len(v):raise ValueError("invalid vk")
            name=bytes(v[20:20+u16(v,2)]).decode("latin1" if u16(v,16)&1 else "utf-16-le").casefold()
            if name not in names:continue
            if name in out:raise ValueError("duplicate selected hive value")
            size=u32(v,4);inline=bool(size&0x80000000);size&=0x7fffffff
            if size>MAX_VALUE:raise AnalysisLimitError("hive value cap")
            if inline:
                if size>4:raise ValueError("invalid inline value")
                data=bytes(v[8:8+size]);pos=p+8
            elif size:
                d,pos=self.cell(u32(v,8))
                if size>len(d):
                    if len(d)<8 or d[:2]!=b"db":raise ValueError("invalid segmented hive value")
                    count=u16(d,2);refs,_=self.cell(u32(d,4))
                    if count!=(size+16343)//16344 or count*4>len(refs):raise ValueError("invalid segment count")
                    blocks=[];seen=set();remaining=size
                    for j in range(count):
                        ref=u32(refs,j*4)
                        if ref in seen:raise ValueError("duplicate hive segment")
                        seen.add(ref);block,_=self.cell(ref);take=min(16344,remaining)
                        if len(block)<take:raise ValueError("short hive segment")
                        blocks.append(bytes(block[:take]));remaining-=take
                    data=b"".join(blocks)
                else:data=bytes(d[:size])
            else:data=b"";pos=p+8
            out[name]=(u32(v,12),data,pos)
        return out

def text_value(item):
    if not item or item[0] not in (1,2):raise ValueError("expected string value")
    return safe_text(item[1].decode("utf-16-le").rstrip("\0"),1024)

def amcache(stream):
    h=Hive(stream)
    root=h.path(["InventoryApplicationFile"] if h.key(h.root)[2].casefold()=="root" else ["Root","InventoryApplicationFile"])
    for off in h.children(root):
        try:
            b,p,_=h.key(off);vals=h.values(off,{"lowercaselongpath","name"})
            path=text_value(vals.get("lowercaselongpath") or vals.get("name"))
            value=u64(b,4)
            fields={"path":path,"timestamp_kind":"registry_key_last_write","filetime_100ns":str(value)}
            yield rec(p+4,"amcache_inventory",filetime(value),fields),None
        except (ValueError,UnicodeError,OverflowError,struct.error):yield None,"invalid Amcache inventory record"

def shimcache(stream):
    h=Hive(stream)
    selected=h.values(h.path(["Select"]),{"current"}).get("current")
    if not selected or selected[0]!=4 or len(selected[1])!=4:raise ValueError("missing current control set")
    current=u32(selected[1],0)
    if not 1<=current<=999:raise ValueError("invalid control set")
    value=h.values(h.path([f"ControlSet{current:03}","Control","Session Manager","AppCompatCache"]),{"appcompatcache"}).get("appcompatcache")
    if not value or value[0]!=3:raise ValueError("missing binary AppCompatCache")
    _,b,base=value
    yield from shimcache_blob(b,base)

def shimcache_blob(b,base=0):
    if len(b)>MAX_VALUE:raise AnalysisLimitError("Shimcache blob cap")
    if len(b)<48 or u32(b,0) not in (48,52):raise ValueError("unsupported Shimcache header")
    pos=u32(b,0);count=u32(b,36 if pos==48 else 40)
    if count>MAX_KEYS:raise AnalysisLimitError("Shimcache record cap")
    for _ in range(count):
        try:
            if pos+14>len(b) or b[pos:pos+4]!=b"10ts":raise ValueError("unsupported Shimcache record")
            end=pos+12+u32(b,pos+8);n=u16(b,pos+12);stamp=pos+14+n
            if not n or n%2 or stamp+12>end or end>len(b):raise ValueError("invalid Shimcache boundaries")
            path=safe_text(b[pos+14:stamp].decode("utf-16-le"),1024)
            raw=u64(b,stamp)
            if stamp+12+u32(b,stamp+8)!=end:raise ValueError("invalid Shimcache data size")
            yield rec(stamp,"shimcache_metadata",filetime(raw),{"path":path,"timestamp_kind":"file_modified","filetime_100ns":str(raw),"registry_value_offset":str(base)}),None
            pos=end
        except (ValueError,UnicodeError,OverflowError,struct.error):yield None,"invalid Shimcache entry; stopped without carving";return
    if any(b[pos:]):yield None,"unexpected nonzero trailing Shimcache bytes"
