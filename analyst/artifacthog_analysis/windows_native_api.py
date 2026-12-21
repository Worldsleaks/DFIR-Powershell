"""Windows-only read-only OS decoders. No API credentials, network or live registry.

ESENT is attached to a private, independently hashed copy, with recovery disabled;
no repair, log replay, or live database acquisition. Fixed table/column allowlist.
"""
import ctypes as C
import datetime as dt
import math
import os
from pathlib import Path
import shutil
import struct
import tempfile
import threading

JET_LOCK=threading.Lock()

MAX_PF=16*1024**2
MAX_ROWS=200000
NETWORK="{973F5D5C-1D90-4944-BE8E-24B94231A174}"
def win_dll(name):
    if os.name!="nt":raise ValueError("Windows analysis host required for this native decoder")
    # Resolve only the OS copy, not a DLL in the working or evidence directory.
    return C.WinDLL(name,winmode=0x800)

def unpack_mam(data):
    if len(data)<8 or data[:4]!=b"MAM\x04":raise ValueError("unsupported MAM header (checksum variant not implemented)")
    size=struct.unpack_from("<I",data,4)[0]
    if not 88<=size<=MAX_PF or len(data)>MAX_PF:raise ValueError("invalid MAM declared size")
    dll=win_dll("ntdll.dll");u=C.c_ulong;ptr=C.c_void_p
    workspace=dll.RtlGetCompressionWorkSpaceSize
    workspace.argtypes=[C.c_ushort,C.POINTER(u),C.POINTER(u)];workspace.restype=C.c_long
    a,b=u(),u()
    if workspace(4,C.byref(a),C.byref(b))!=0 or not 0<b.value<=MAX_PF:raise ValueError("XPRESS workspace unavailable")
    work=C.create_string_buffer(b.value);out=C.create_string_buffer(size);src=C.create_string_buffer(data[8:]);written=u()
    decompress=dll.RtlDecompressBufferEx
    decompress.argtypes=[C.c_ushort,ptr,u,ptr,u,C.POINTER(u),ptr];decompress.restype=C.c_long
    if decompress(4,out,size,src,len(data)-8,C.byref(written),work)!=0 or written.value!=size:
        raise ValueError("XPRESS Huffman decompression failed")
    return out.raw

def ole_date(value):
    if not isinstance(value,float) or not math.isfinite(value) or not 0<=value<=2958465:
        raise ValueError("invalid SRUM OLE time")
    return (dt.datetime(1899,12,30,tzinfo=dt.timezone.utc)+dt.timedelta(days=value)).isoformat(timespec="microseconds").replace("+00:00","Z")

U=C.c_uint32; I=C.c_int32; H=C.c_size_t; P=C.c_void_p; W=C.c_wchar_p
class Column(C.Structure):
    _fields_=[("cbStruct",U),("columnid",U),("coltyp",U),("country",C.c_uint16),("langid",C.c_uint16),("cp",C.c_uint16),("collate",C.c_uint16),("cbMax",U),("grbit",U)]

class Jet:
    def __init__(self):
        self.dll=win_dll("esent.dll")
    def call(self,name,args,*values,allowed=()):
        fn=getattr(self.dll,name);fn.argtypes=args;fn.restype=I
        status=fn(*values)
        if status!=0 and status not in allowed:raise ValueError(f"{name} status {status}")
        return status
    def page_size(self,page):
        # DatabasePageSize is a global engine setting and must precede instance creation.
        status=self.call("JetSetSystemParameterW",[C.POINTER(H),H,U,H,W],None,0,64,page,None,allowed=(-1030,))
        if status:
            actual=H()
            self.call("JetGetSystemParameterW",[H,H,U,C.POINTER(H),P,U],0,0,64,C.byref(actual),None,0)
            if actual.value!=page:raise ValueError("ESENT engine initialized with incompatible page size")
    def rows(self,ses,db,name,columns):
        table=H()
        self.call("JetOpenTableW",[H,U,W,P,U,U,C.POINTER(H)],ses,db,name,None,0,4,C.byref(table))
        try:
            cols={}
            for key,types in columns.items():
                col=Column();col.cbStruct=C.sizeof(Column)
                self.call("JetGetTableColumnInfoW",[H,H,W,P,U,U],ses,table,key,C.byref(col),C.sizeof(col),0)
                if col.coltyp not in types:raise ValueError("unsupported SRUM column type")
                cols[key]=col.columnid
            move=-(2**31);count=0
            while self.call("JetMove",[H,H,I,U],ses,table,move,0,allowed=(-1603,))==0:
                move=1;count+=1
                if count>MAX_ROWS:raise ValueError("SRUM row cap")
                row={}
                for key,col in cols.items():
                    data=C.create_string_buffer(8192);n=U()
                    status=self.call("JetRetrieveColumn",[H,H,U,P,U,C.POINTER(U),U,P],ses,table,col,data,len(data),C.byref(n),0,None,allowed=(1004,1006))
                    row[key]=None if status or n.value>len(data) else data.raw[:n.value]
                yield count,row
        finally:self.call("JetCloseTable",[H,H],ses,table)

    def database(self,stream,work):
        path=Path(work)/"source.edb";stream.seek(0)
        header=stream.read(4096)
        if len(header)<4096 or header[4:8]!=b"\xef\xcd\xab\x89":raise ValueError("invalid ESE signature")
        if struct.unpack_from("<I",header,52)[0]!=3:raise ValueError("dirty or unsupported ESE database state; no repair or log replay")
        page=struct.unpack_from("<I",header,236)[0]
        if page not in (2048,4096,8192,16384,32768):raise ValueError("unsupported ESE page size")
        stream.seek(0)
        with path.open("xb") as f:shutil.copyfileobj(stream,f,1024**2)
        instance=H();ses=H();db=U();initialized=False;opened=False;attached=False;session=False
        try:
            self.page_size(page)
            self.call("JetCreateInstanceW",[C.POINTER(H),W],C.byref(instance),"ArtifactHog-"+Path(work).name)
            for key,value,text in ((0,0,str(Path(work))+os.sep),(1,0,str(Path(work)/"temp.edb")),(2,0,str(Path(work))+os.sep),(34,0,"off")):
                self.call("JetSetSystemParameterW",[C.POINTER(H),H,U,H,W],C.byref(instance),0,key,value,text)
            self.call("JetInit",[C.POINTER(H)],C.byref(instance));initialized=True
            self.call("JetBeginSessionW",[H,C.POINTER(H),W,W],instance,C.byref(ses),None,None);session=True
            self.call("JetAttachDatabaseW",[H,W,U],ses,str(path),1);attached=True
            self.call("JetOpenDatabaseW",[H,W,W,C.POINTER(U),U],ses,str(path),None,C.byref(db),1);opened=True
            self.call("JetBeginTransaction",[H],ses)
            yield ses,db
            self.call("JetCommitTransaction",[H,U],ses,0)
        finally:
            # JetTerm cleanup closes any failed read transaction; private temp only.
            if opened:
                self.dll.JetRollback.argtypes=[H,U];self.dll.JetRollback(ses,0)
                self.dll.JetCloseDatabase.argtypes=[H,U,U];self.dll.JetCloseDatabase(ses,db,0)
            if attached:
                self.dll.JetDetachDatabaseW.argtypes=[H,W];self.dll.JetDetachDatabaseW(ses,str(path))
            if session:
                self.dll.JetEndSession.argtypes=[H,U];self.dll.JetEndSession(ses,0)
            if initialized or instance.value:
                self.dll.JetTerm.argtypes=[H];self.dll.JetTerm(instance)

def srum_rows(jet,ses,db):
    from .native_windows import safe_text,rec
    def int32(x):return struct.unpack("<i",x)[0]
    def int64(x):return struct.unpack("<q",x)[0]
    app={}
    # Do not parse user SIDs or other tables. Type 0-2 are candidate UTF-16 app identities.
    for _,row in jet.rows(ses,db,"SruDbIdMapTable",{"IdType":{2},"IdIndex":{4},"IdBlob":{9,11}}):
        try:
            if row["IdType"] not in (b"\x00",b"\x01",b"\x02"):continue
            k=int32(row["IdIndex"])
            name=safe_text(row["IdBlob"].decode("utf-16-le").rstrip("\0"),1024)
            if k in app and app[k]!=name:app[k]=None
            else:app[k]=name
        except (ValueError,TypeError,AttributeError,UnicodeError,struct.error):continue
    for ordinal,row in jet.rows(ses,db,NETWORK,{"AutoIncId":{4},"TimeStamp":{8},"AppId":{4},"BytesSent":{15},"BytesRecvd":{15}}):
        try:
            k=int32(row["AppId"]);sent=int64(row["BytesSent"]);received=int64(row["BytesRecvd"]);rid=int32(row["AutoIncId"])
            if k<0 or rid<0 or sent<0 or received<0:raise ValueError("negative SRUM counter")
            fields={"srum_app_id":k,"srum_record_id":rid,"bytes_sent":str(sent),"bytes_received":str(received)}
            if app.get(k):fields["image"]=app[k]
            stamp=ole_date(struct.unpack("<d",row["TimeStamp"])[0])
            yield rec(ordinal-1,"srum_network_usage",stamp,fields,"provider_aggregate"),None
        except (ValueError,TypeError,struct.error,OverflowError):yield None,"invalid SRUM network row"

def srum(stream):
    jet=Jet()
    with JET_LOCK,tempfile.TemporaryDirectory(prefix="artifacthog-ese-") as work:
        from contextlib import contextmanager
        with contextmanager(jet.database)(stream,work) as (ses,db):
            yield from srum_rows(jet,ses,db)
