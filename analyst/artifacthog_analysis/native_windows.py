"""Bounded offline Windows artifact readers, with byte-level provenance.

Adapted from the user's ChronoForge original limited FILE/SCCA readers; layout
references are documented in DEEP_FORENSICS_GUIDE.md. Never reads a raw device,
runs an external tool, or reads credentials. Non-native CSV is a derivative.
"""
import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import struct
import tempfile
import uuid
from .evidence import open_regular, safe_output, HEX, AnalysisLimitError
from .report import exclusive
from . import __version__

MAX_INPUT=512*1024**2
MAX_RECORDS=200000
MAX_PF=16*1024**2
KINDS=("prefetch","mft","usn","lnk-header","amcache","shimcache","shimcache-blob","srum","amcache-csv","shimcache-csv","srum-csv")
CLOCKS=("created","modified","record_changed","accessed")
def u16(b,o):return struct.unpack_from("<H",b,o)[0]
def u32(b,o):return struct.unpack_from("<I",b,o)[0]
def u64(b,o):return struct.unpack_from("<Q",b,o)[0]
def filetime(v):
    if not v:raise ValueError("unset FILETIME")
    d=dt.datetime(1601,1,1,tzinfo=dt.timezone.utc)+dt.timedelta(microseconds=v//10)
    return d.isoformat(timespec="microseconds").replace("+00:00","Z")
def safe_text(v,limit=260):
    if not isinstance(v,str) or not v or len(v)>limit or any(not c.isprintable() for c in v):raise ValueError("invalid textual field")
    return v
def rec(offset,kind,stamp,fields,basis="artifact_timestamp",**extra):
    return {"record":offset+1,"event_type":kind,"timestamp":stamp,"time_basis":basis,"fields":fields,**extra}

def prefetch(stream):
    b=stream.read(MAX_PF+1)
    if len(b)>MAX_PF:raise AnalysisLimitError("Prefetch size cap")
    compressed=b.startswith(b"MAM")
    if compressed:
        from .windows_native_api import unpack_mam
        b=unpack_mam(b)
    if len(b)<88 or b[4:8]!=b"SCCA" or u32(b,12)!=len(b):raise ValueError("invalid uncompressed SCCA header")
    version=u32(b,0);metric=u32(b,84)
    layouts={17:(152,120,1,144),23:(240,128,1,152),26:(304,128,8,208),31:(296,128,8,200)}
    if version==30 and metric in (296,304):layout=(metric,128,8,200 if metric==296 else 208)
    else:layout=layouts.get(version)
    if layout is None:raise ValueError("unsupported Prefetch layout")
    info,offset,count,run_offset=layout
    if len(b)<info or metric!=info or offset+count*8>info or run_offset+4>info:raise ValueError("invalid Prefetch boundaries")
    name=safe_text(b[16:76].decode("utf-16-le","strict").split("\0",1)[0])
    emitted=False
    for i in range(count):
        pos=offset+i*8;value=u64(b,pos)
        if value:
            try:stamp=filetime(value)
            except (ValueError,OverflowError):yield None,"invalid FILETIME";continue
            emitted=True
            yield rec(pos,"prefetch_run",stamp,{"image":name,"compressed_mam":compressed,"scca_version":version,"run_count":u32(b,run_offset),"run_slot":i,"filetime_100ns":str(value),"prefetch_hash":f"{u32(b,76):08x}"}),None
    if not emitted:yield None,"no populated run timestamps"

def lnk_header(stream):
    """MS-SHLLINK header only; never resolve links, read targets/arguments or execute."""
    b=stream.read(76)
    if len(b)!=76 or u32(b,0)!=76 or b[4:20]!=uuid.UUID("00021401-0000-0000-c000-000000000046").bytes_le:
        raise ValueError("invalid Shell Link header")
    if any(b[66:76]):raise ValueError("nonzero reserved Shell Link header fields")
    emitted=False
    for pos,clock in ((28,"target_created"),(36,"target_accessed"),(44,"target_modified")):
        raw=u64(b,pos)
        if not raw:continue
        try:stamp=filetime(raw)
        except (ValueError,OverflowError):yield None,"invalid target FILETIME";continue
        emitted=True
        yield rec(pos,"lnk_target_metadata",stamp,{"timestamp_kind":clock,"target_size_low32":u32(b,52),
                   "link_flags":u32(b,20),"target_attributes":u32(b,24),"filetime_100ns":str(raw)}),None
    if not emitted:yield None,"no populated target metadata timestamps"

def mft(stream,record_size,sector_size):
    if record_size not in (512,1024,2048,4096,8192,16384) or sector_size not in (512,4096) or record_size%sector_size:raise ValueError("invalid geometry")
    offset=0
    while raw:=stream.read(record_size):
        base=offset;offset+=record_size
        if len(raw)!=record_size:yield None,"truncated FILE record";break
        if not any(raw):continue
        try:
            b=bytearray(raw)
            if b[:4]!=b"FILE":raise ValueError("not a FILE record")
            usa,number=u16(b,4),u16(b,6);pos=u16(b,20);used=u32(b,24);flags=u16(b,22);seq=u16(b,16)
            if number!=record_size//sector_size+1 or usa<42 or usa+2*number>pos or not 42<=pos<used<=record_size:raise ValueError("invalid fixup or attribute boundaries")
            marker=b[usa:usa+2]
            for i in range(1,number):
                off=i*sector_size-2
                if b[off:off+2]!=marker:raise ValueError("FILE record fix-up mismatch")
                b[off:off+2]=b[usa+2*i:usa+2*i+2]
            attrs=[];extension=False;end=False
            while pos+4<=used:
                typ=u32(b,pos)
                if typ==0xffffffff:end=True;break
                if pos+24>used:raise ValueError("short attribute header")
                length=u32(b,pos+4)
                if length<24 or length%8 or pos+length>used:raise ValueError("invalid attribute length")
                if typ==0x20:extension=True
                if typ in (0x10,0x30):
                    if b[pos+8]!=0:raise ValueError("nonresident timestamp attribute")
                    vlen,voff=u32(b,pos+16),u16(b,pos+20)
                    if voff<24 or voff+vlen>length:raise ValueError("invalid resident value")
                    at=pos+voff;v=b[at:at+vlen];name=None;parent=None
                    if typ==0x10:
                        if len(v)<48:raise ValueError("short SI")
                        start=0
                    else:
                        if len(v)<66 or 66+v[64]*2>len(v):raise ValueError("short FN")
                        name=safe_text(bytes(v[66:66+v[64]*2]).decode("utf-16-le","strict"));parent=f"{u64(v,0):016x}";start=8
                    for i,clock in enumerate(CLOCKS):
                        value=u64(v,start+8*i)
                        if not value:continue
                        try:stamp=filetime(value)
                        except (ValueError,OverflowError):raise ValueError("invalid FILETIME")
                        fields={"mft_record":base//record_size,"sequence_number":seq,"in_use":bool(flags&1),"directory":bool(flags&2),"attribute":"si" if typ==0x10 else "fn","timestamp_kind":clock,"filetime_100ns":str(value)}
                        if name is not None:fields.update(path=name,parent_reference=parent)
                        attrs.append(rec(base+at+start+8*i,"mft_timestamp",stamp,fields))
                pos+=length
            if not end:raise ValueError("missing attribute terminator")
            if extension:yield None,"ATTRIBUTE_LIST present; extensions not resolved"
            for item in attrs:yield item,None
        except (ValueError,struct.error,UnicodeError,OverflowError) as e:yield None,str(e)

def usn(stream):
    """Contiguous exported record stream V2/V3, no FSCTL response prefix or carving."""
    offset=0
    while header:=stream.read(8):
        if len(header)!=8:yield None,"truncated USN header";break
        size,major,minor=struct.unpack("<IHH",header)
        if size<8 or size%8 or size>65536:yield None,"invalid USN record length; stopped without resynchronizing";break
        tail=stream.read(size-8);base=offset;offset+=size
        if len(tail)!=size-8:yield None,"truncated USN record";break
        b=header+tail
        if minor!=0 or major not in (2,3):yield None,"unsupported USN version";continue
        refsize=8 if major==2 else 16
        stampoff=16+2*refsize
        nameoff=stampoff+24
        try:
            if len(b)<nameoff+4:raise ValueError("short USN record")
            n,pos=u16(b,nameoff),u16(b,nameoff+2)
            if not n or n%2 or pos%2 or pos<nameoff+4 or pos+n>len(b):raise ValueError("invalid USN name range")
            name=safe_text(b[pos:pos+n].decode("utf-16-le","strict"))
            raw=u64(b,stampoff)
            yield rec(base,"usn_change",filetime(raw),{"path":name,"file_reference":b[8:8+refsize].hex(),"parent_reference":b[8+refsize:8+2*refsize].hex(),"usn":str(struct.unpack_from("<q",b,8+2*refsize)[0]),"usn_version":major,"reason_flags":u32(b,stampoff+8),"source_flags":u32(b,stampoff+12),"filetime_100ns":str(raw)},"source"),None
        except (ValueError,struct.error,UnicodeError,OverflowError) as e:yield None,str(e)

# Explicit normalized external CSV contracts, not third-party parser output
# guessed from ambiguous columns. Never interpret URL, command line or content.
def external_csv(stream,kind):
    from .timeline import source_rows,timestamp
    required={"amcache-csv":("TimestampUtc","Path","TimestampKind"),"shimcache-csv":("TimestampUtc","Path","TimestampKind"),"srum-csv":("TimestampUtc","Application","BytesSent","BytesReceived")}[kind]
    for i,row in source_rows(stream,required):
        try:
            if not row:raise ValueError("invalid CSV row")
            stamp=timestamp(row["TimestampUtc"])
            if not stamp:raise ValueError("explicit offset required")
            if kind=="srum-csv":
                fields={"image":safe_text(row["Application"])}
                for col,key in (("BytesSent","bytes_sent"),("BytesReceived","bytes_received")):
                    v=row[col]
                    if not re.fullmatch(r"[0-9]{1,20}",v) or int(v)>=2**64:raise ValueError("invalid byte counter")
                    fields[key]=v
                basis="provider_aggregate"
            else:
                mode=row["TimestampKind"]
                if mode not in {"file_modified","inventory_observed","entry_modified","unknown_metadata_time"}:raise ValueError("unknown metadata time semantics")
                fields={"path":safe_text(row["Path"]),"timestamp_kind":mode};basis="artifact_timestamp"
            yield rec(i-1,kind.replace("-csv","_metadata"),stamp,fields,basis),None
        except (ValueError,TypeError):yield None,"invalid external normalized CSV row"

def parse(stream,kind,record_size=1024,sector_size=512):
    if kind=="prefetch":return prefetch(stream)
    if kind=="lnk-header":return lnk_header(stream)
    if kind=="mft":return mft(stream,record_size,sector_size)
    if kind=="usn":return usn(stream)
    if kind in ("amcache","shimcache"):
        from . import registry_forensics
        return getattr(registry_forensics,kind)(stream)
    if kind=="shimcache-blob":
        from .registry_forensics import shimcache_blob,MAX_VALUE
        return shimcache_blob(stream.read(MAX_VALUE+1))
    if kind=="srum":
        from .windows_native_api import srum
        return srum(stream)
    if kind.endswith("-csv") and kind in KINDS:return external_csv(stream,kind)
    raise ValueError("unsupported native source type")

def inspect(path,expected,kind,output,record_size=1024,sector_size=512):
    """Explicit extracted input + externally recorded content digest; not an acquisition."""
    if not isinstance(expected,str) or not HEX.fullmatch(expected):raise ValueError("expected SHA-256 required")
    target=safe_output(output,path);source=Path(path)
    from .ai_export import Privacy,encoded,artifact_id,digest
    privacy=Privacy()
    with tempfile.SpooledTemporaryFile(max_size=4*1024**2,mode="w+b") as copy:
        h=hashlib.sha256();size=0
        with open_regular(source,cap=MAX_INPUT) as f:
            while block:=f.read(1024**2):
                size+=len(block)
                if size>MAX_INPUT:raise AnalysisLimitError("source size cap")
                h.update(block);copy.write(block)
        sha=h.hexdigest()
        if sha!=expected.lower():raise ValueError("source digest mismatch")
        copy.seek(0)
        target.mkdir(mode=0o700)
        marker=target/"INCOMPLETE"
        with exclusive(marker) as out:out.write("Incomplete native derivative; do not share.\n")
        count=omitted=0;limited=False;reasons={}
        locator={"shimcache":"registry_value_logical_offset","shimcache-blob":"registry_value_logical_offset","srum":"ese_table_logical_row","prefetch":"one_based_decoded_scca_offset"}.get(kind,"csv_logical_record" if kind.endswith("-csv") else "one_based_byte_offset")
        aid=artifact_id(kind,sha)
        with exclusive(target/"native_events.jsonl") as out:
            try:
                for row,error in parse(copy,kind,record_size,sector_size):
                    if count+omitted>=MAX_RECORDS:limited=True;break
                    if error:
                        omitted+=1;reasons[error]=reasons.get(error,0)+1;continue
                    cleaned=privacy.fields(row["fields"],set(row["fields"]))
                    out.write(encoded({"schema":"artifacthog.native/1","event_type":row["event_type"],"timestamp_utc":row["timestamp"],"time_basis":row["time_basis"],"fields":cleaned,"evidence":{"artifact_id":aid,"sha256":sha,"record":row["record"],"locator":locator}}).decode("ascii"));count+=1
            except (ValueError,UnicodeError,OverflowError,AnalysisLimitError,struct.error,OSError) as exc:
                limited=True;omitted+=1;reason=type(exc).__name__+": "+str(exc)[:180] if isinstance(exc,(ValueError,AnalysisLimitError)) and not isinstance(exc,UnicodeError) else type(exc).__name__;reasons[reason]=reasons.get(reason,0)+1
        context={"schema":"artifacthog.native/1","analysis_version":__version__,"kind":kind,"source_sha256":sha,"source_bytes":size,"verified_external_digest":True,"verified_acquisition":False,"external_csv":kind.endswith("-csv"),"records":count,"omitted":omitted,"limitation_reasons":reasons,"limited":limited or omitted>0 or count==0,"notice":"Metadata timestamps and aggregates do not prove execution. External CSV lineage is not established by its digest. Locator semantics depend on source: physical hive/file offset, decoded SCCA offset, Shimcache value offset, ESE row or CSV logical row. Pseudonyms are not anonymization."}
        with exclusive(target/"coverage.json") as out:json.dump(context,out,indent=2)
        with exclusive(target/"SHA256SUMS") as out:
            for name in ("coverage.json","native_events.jsonl"):out.write(f"{digest(target/name)}  {name}\n")
        marker.unlink();return context

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--input",required=True);p.add_argument("--sha256",required=True);p.add_argument("--kind",choices=KINDS,required=True);p.add_argument("--output",required=True)
    p.add_argument("--record-size",type=int,default=1024);p.add_argument("--sector-size",type=int,default=512)
    a=p.parse_args(argv)
    try:r=inspect(a.input,a.sha256,a.kind,a.output,a.record_size,a.sector_size);print(json.dumps(r));return 2 if r["limited"] else 0
    except (ValueError,OSError,AnalysisLimitError):print("Native analysis failed: verify source, digest, geometry and output.");return 1
if __name__=="__main__":raise SystemExit(main())
