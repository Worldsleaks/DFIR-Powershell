package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const linuxMeta = `{"EvidenceSchemaVersion":"1.0.0","Platform":"Linux","Version":"2.1.0-rc.2","CaseId":"TEST","ComputerName":"host","Elevated":false,"StartedUtc":"2026-01-01T00:00:00Z","CollectionEndedUtc":"2026-01-01T00:00:01Z","Status":"CompletedWithRecordedOutcomes","Outcomes":{"Collected":1}}`
const legacyWindowsMeta = `{"Version":"2.0.0-rc.1","CaseId":"TEST","ComputerName":"host","Elevated":true,"PowerShellVersion":"5.1","StartedUtc":"2026-01-01T00:00:00.1234567Z","CollectionEndedUtc":"2026-01-01T00:00:01Z","Status":"Partial","Outcomes":[{"Name":"Failed","Count":1}]}`

func digest(b []byte) string { h:=sha256.Sum256(b);return hex.EncodeToString(h[:]) }
func fixture(meta string,bom bool)map[string][]byte{
	files:=map[string][]byte{"acquisition.json":[]byte(meta),"acquisition-status.csv":[]byte("Artifact,Source,Status,StartedUtc,EndedUtc,Bytes,Detail\nnested/readme.txt,fixture,Collected,2026-01-01T00:00:00Z,2026-01-01T00:00:01Z,4,\n"),"ArtifactHog.log":[]byte("synthetic\n"),"nested/readme.txt":[]byte("data"),".hidden":[]byte("hidden")}
	if bom {files["acquisition.json"]=append([]byte{0xef,0xbb,0xbf},files["acquisition.json"]...)}
	var b bytes.Buffer
	if bom {b.Write([]byte{0xef,0xbb,0xbf})}
	w:=csv.NewWriter(&b);w.UseCRLF=bom;_ = w.Write([]string{"Path","Bytes","SHA256"})
	var keys []string;for name:=range files{keys=append(keys,name)};sort.Strings(keys)
	for _,name:=range keys{v:=files[name];hash:=digest(v);if bom{hash=strings.ToUpper(hash)};_ = w.Write([]string{name,fmt.Sprint(len(v)),hash})};w.Flush()
	files[manifest]=b.Bytes();return files
}
func dirFixture(t *testing.T,files map[string][]byte)string{
	t.Helper();root:=t.TempDir()
	for name,data:=range files{p:=filepath.Join(root,filepath.FromSlash(name));if err:=os.MkdirAll(filepath.Dir(p),0700);err!=nil{t.Fatal(err)};if err:=os.WriteFile(p,data,0600);err!=nil{t.Fatal(err)}}
	return root
}
func zipFixture(t *testing.T,files map[string][]byte,legacy bool,extra func(*zip.Writer))string{
	t.Helper();p:=filepath.Join(t.TempDir(),"evidence.zip")
	f,err:=os.Create(p);if err!=nil{t.Fatal(err)}
	z:=zip.NewWriter(f)
	for name,data:=range files{
		if legacy{name=strings.ReplaceAll(name,"/","\\")}
		w,err:=z.Create(name);if err!=nil{t.Fatal(err)};if _,err=w.Write(data);err!=nil{t.Fatal(err)}
	}
	if extra!=nil{extra(z)}
	if err=z.Close();err!=nil{t.Fatal(err)};if err=f.Close();err!=nil{t.Fatal(err)};return p
}
func TestDirectoryAndExternalHash(t *testing.T){
	files:=fixture(linuxMeta,false);p:=dirFixture(t,files)
	var r report
	if err:=inspect(p,digest(files[manifest]),&r);err!=nil||r.Files!=5||r.Schema!="1.0.0"||!r.DigestCompared||!r.StatusValidated{t.Fatalf("%+v %v",r,err)}
	if err:=inspect(p,strings.Repeat("0",64),&report{});err==nil{t.Fatal("wrong hash accepted")}
	if err:=os.WriteFile(filepath.Join(p,"nested","readme.txt"),[]byte("evil"),0600);err!=nil{t.Fatal(err)}
	if err:=inspect(p,"",&report{});err==nil{t.Fatal("same-size tampering accepted")}
}
func TestZIPLegacyWindows(t *testing.T){
	files:=fixture(legacyWindowsMeta,true)
	p:=zipFixture(t,files,true,func(z *zip.Writer){if _,err:=z.Create("empty/");err!=nil{t.Fatal(err)}})
	data,err:=os.ReadFile(p);if err!=nil{t.Fatal(err)}
	var r report
	if err=inspect(p,digest(data),&r);err!=nil||r.Platform!="Windows"||r.Schema!="legacy-unversioned"||r.CollectionStatus!="Partial"{t.Fatalf("%+v %v",r,err)}
}
func TestRejectZIPEntries(t *testing.T){
	for _,name:=range []string{"../escaped","/absolute","C:/drive","nested/../escape","nested\\..\\escape","nested/readme.txt","NESTED/README.TXT","nested","extra.txt","nested/readme.txt/","nested//bad"}{
		t.Run(strings.ReplaceAll(name,"/","_"),func(t *testing.T){
			p:=zipFixture(t,fixture(linuxMeta,false),false,func(z *zip.Writer){if _,err:=z.Create(name);err!=nil{t.Fatal(err)}})
			if err:=inspect(p,"",&report{});err==nil{t.Errorf("accepted %q",name)}
		})
	}
	p:=zipFixture(t,fixture(linuxMeta,false),false,func(z *zip.Writer){
		h:=&zip.FileHeader{Name:"link"};h.SetMode(os.ModeSymlink|0777)
		w,err:=z.CreateHeader(h);if err!=nil{t.Fatal(err)};_,_=w.Write([]byte("acquisition.json"))
	})
	if err:=inspect(p,"",&report{});err==nil{t.Fatal("accepted symlink in ZIP")}
}
func TestRejectManifest(t *testing.T){
	base:="Path,Bytes,SHA256\n"
	for _,name:=range []string{"../x","/x","C:/x","a\\b","a//b","a/./b","manifest.sha256.csv"}{
		if _,_,err:=parseManifest([]byte(base+name+",0,"+strings.Repeat("0",64)+"\n"));err==nil{t.Errorf("accepted %q",name)}
	}
	files:=fixture(linuxMeta,false)
	for _,extra:=range []string{"nested/readme.txt,4,","NESTED/README.TXT,4,","bad,-1,","big,999999999999999999999,","bad,0,garbage"}{
		m:=append(append([]byte(nil),files[manifest]...),[]byte(extra+strings.Repeat("0",64)+"\n")...)
		if _,_,err:=parseManifest(m);err==nil{t.Errorf("accepted %q",extra)}
	}
}
func TestMissingUnexpectedAndUnknownSchema(t *testing.T){
	for _,change:=range []string{"missing","extra","unknown","metadata","symlink"}{
		t.Run(change,func(t *testing.T){
			m:=linuxMeta;if change=="unknown"{m=strings.ReplaceAll(m,"1.0.0","7.0.0")};if change=="metadata"{m=strings.Replace(m,"CompletedWithRecordedOutcomes","Partial",1)}
			files:=fixture(m,false)
			if change=="missing"{delete(files,".hidden")};if change=="extra"{files["unlisted"]=[]byte("x")}
			p:=dirFixture(t,files)
			if change=="symlink"{if err:=os.Symlink(filepath.Join(p,"acquisition.json"),filepath.Join(p,"link"));err!=nil{t.Skip(err)}}
			if err:=inspect(p,"",&report{});err==nil{t.Fatal("accepted invalid evidence")}
		})
	}
}
func TestCLI(t *testing.T){
	p:=dirFixture(t,fixture(linuxMeta,false));var out,errOut bytes.Buffer
	if rc:=execute([]string{"--json",p},&out,&errOut);rc!=0||!strings.Contains(out.String(),`"verified":true`){t.Fatalf("%d %s %s",rc,out.String(),errOut.String())}
	out.Reset();if rc:=execute([]string{"--sha256",strings.Repeat("0",64),"--json",p},&out,&errOut);rc!=1||!strings.Contains(out.String(),`"verified":false`){t.Fatalf("%d %s",rc,out.String())}
	if rc:=execute([]string{"--sha256","bad",p},&out,&errOut);rc!=2{t.Fatal(rc)}
}

func TestRejectAmbiguousMetadata(t *testing.T) {
	windowsCompleted := strings.Replace(strings.Replace(legacyWindowsMeta, `"Status":"Partial"`, `"Status":"CompletedWithRecordedOutcomes"`, 1), `"Name":"Failed"`, `"Name":"Collected"`, 1)
	cases := map[string]string{
		"duplicate top-level member": strings.Replace(linuxMeta, `"Status":`, `"Status":"Partial","Status":`, 1),
		"escape-equivalent duplicate": strings.Replace(linuxMeta, `"Status":`, `"Statu\u0073":"Partial","Status":`, 1),
		"duplicate nested member": strings.Replace(linuxMeta, `"Collected":1`, `"Collected":0,"Collected":1`, 1),
		"null Linux count": strings.Replace(linuxMeta, `"Collected":1`, `"Collected":null`, 1),
		"missing Windows count": strings.Replace(windowsCompleted, `,"Count":1`, "", 1),
		"null Windows count": strings.Replace(windowsCompleted, `"Count":1`, `"Count":null`, 1),
		"case-aliased Windows count": strings.Replace(windowsCompleted, `"Count":1`, `"count":1`, 1),
		"invalid count": strings.Replace(linuxMeta, `"Collected":1`, `"Collected":1.5`, 1),
		"oversized case ID": strings.Replace(linuxMeta, `"CaseId":"TEST"`, `"CaseId":"`+strings.Repeat("x",257)+`"`, 1),
		"deep extension": strings.TrimSuffix(linuxMeta,"}")+`,"extra":`+strings.Repeat("[",70)+"0"+strings.Repeat("]",70)+"}",
	}
	for name,meta := range cases {
		t.Run(name,func(t *testing.T){
			p:=dirFixture(t,fixture(meta,false))
			if err:=inspect(p,"",&report{}); err==nil { t.Fatal("accepted ambiguous or invalid metadata") }
		})
	}
}
func TestPathBounds(t *testing.T) {
	for _,name := range []string{strings.Repeat("x",maxPathBytes+1),strings.Repeat("a/",maxPathDepth)+"end"} {
		if _,err:=canonical(name,false);err==nil{t.Fatal("unbounded path accepted")}
	}
}
func TestDigestComparedOnInvalidZIP(t *testing.T) {
	p:=filepath.Join(t.TempDir(),"bad.zip");data:=[]byte("not a ZIP")
	if err:=os.WriteFile(p,data,0600);err!=nil{t.Fatal(err)}
	var r report
	if err:=inspect(p,digest(data),&r);err==nil||!r.DigestCompared{t.Fatalf("%+v %v",r,err)}
}

func TestStatusSemanticChecks(t *testing.T) {
    for _,state:=range []string{"unknown","wrong_bytes","missing_collected","count_mismatch","bad_time"} {
        t.Run(state,func(t *testing.T){
            f:=fixture(linuxMeta,false)
            old:=string(f["acquisition-status.csv"])
            updated:=old
            switch state {
            case "unknown":updated=strings.Replace(old,",Collected,",",Other,",1)
            case "wrong_bytes":updated=strings.Replace(old,",4,\n",",5,\n",1)
            case "missing_collected":updated=strings.Replace(old,"nested/readme.txt","missing.txt",1)
            case "count_mismatch":updated=strings.Replace(old,",Collected,",",Partial,",1)
            case "bad_time":updated=strings.Replace(old,"2026-01-01T00:00:00Z","invalid",1)
            }
            f["acquisition-status.csv"]=[]byte(updated)
            // Re-seal the status change to prove the semantic check, not a hash mismatch.
            var b bytes.Buffer
            w:=csv.NewWriter(&b);_ = w.Write([]string{"Path","Bytes","SHA256"})
            for name,data:=range f{if name!=manifest{_ = w.Write([]string{name,fmt.Sprint(len(data)),digest(data)})}}
            w.Flush();f[manifest]=b.Bytes()
            if err:=inspect(dirFixture(t,f),"",&report{});err==nil{t.Fatal("accepted inconsistent status envelope")}
        })
    }
}

func TestDuplicateOutcomeRejected(t *testing.T) {
    status:=[]byte("Artifact,Source,Status,StartedUtc,EndedUtc,Bytes,Detail\na.txt,fixture,Collected,2026-01-01T00:00:00Z,2026-01-01T00:00:01Z,4,\nA.txt,fixture,Collected,2026-01-01T00:00:00Z,2026-01-01T00:00:01Z,4,\n")
    r:=report{outcomes:map[string]int64{"Collected":2}}
    want:=map[string]entry{"a.txt":{size:4},"A.txt":{size:4}}
    if err:=validateStatus(status,want,&r);err==nil{t.Fatal("duplicate case alias accepted")}
}
