package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func mustWrite(t *testing.T,path,data string){
	t.Helper()
	if err:=os.WriteFile(path,[]byte(data),0600);err!=nil{t.Fatal(err)}
}

func TestArguments(t *testing.T){
	c,_,err:=parseArgs([]string{"--out","/evidence","--case-id","IR-1","--max-artifact-mib","2","--log-tail-mib","10"},io.Discard)
	if err!=nil || c.MaxArtifact!=2*mib || c.LogTail!=2*mib || c.CaseID!="IR-1"{t.Fatalf("invalid config: %+v %v",c,err)}
	for _,args:=range [][]string{{"--max-total-mib","0"},{"--timeout","0s"},{"--log-hours","999"},{"--unknown"},{"extra"},{"--max-processes","0"}}{
		if _,_,err:=parseArgs(args,io.Discard);err==nil{t.Fatalf("accepted invalid arguments: %v",args)}
	}
	if _,v,err:=parseArgs([]string{"--version"},io.Discard);err!=nil||!v{t.Fatal("version flag failed")}
}

func TestUniquePrivatePaths(t *testing.T){
	parent:=t.TempDir()
	r1,err:=newRunDir(parent,"bad/host");if err!=nil{t.Fatal(err)}
	r2,err:=newRunDir(parent,"bad/host");if err!=nil{t.Fatal(err)}
	if r1==r2 || filepath.Dir(r1)!=parent || filepath.Dir(r2)!=parent{t.Fatal("unsafe or reused path")}
	if st,err:=os.Stat(r1);err!=nil||st.Mode().Perm()!=0700{t.Fatal("run directory not private")}
	f,err:=createPrivate(filepath.Join(r1,"test"));if err!=nil{t.Fatal(err)};f.Close()
	if st,err:=os.Stat(filepath.Join(r1,"test"));err!=nil||st.Mode().Perm()!=0600{t.Fatal("file not private")}
	if f,err:=createPrivate(filepath.Join(r1,"test"));err==nil{f.Close();t.Fatal("overwrote prior evidence")}
}

func TestOutcomesAndBudget(t *testing.T){
	root:=t.TempDir();var log bytes.Buffer
	c:=collector{root:root,log:&log,cfg:config{MaxArtifact:8,MaxTotal:12}}
	c.capture("ok.txt","fixture",func(w io.Writer)(string,error){_,err:=io.WriteString(w,"abc");return "",err})
	c.capture("empty.txt","fixture",func(w io.Writer)(string,error){return "",nil})
	c.skip("missing.txt","fixture","Unavailable","not installed")
	c.capture("failed.txt","fixture",func(w io.Writer)(string,error){return "",errors.New("failed before writing")})
	c.capture("partial.txt","fixture",func(w io.Writer)(string,error){_,err:=io.WriteString(w,"0123456789");return "",err})
	c.capture("ok.txt","fixture",func(w io.Writer)(string,error){t.Fatal("overwritten");return "",nil})
	c.capture("budget.txt","fixture",func(w io.Writer)(string,error){_,err:=io.WriteString(w,"abcd");return "",err})
	c.capture("exhausted.txt","fixture",func(w io.Writer)(string,error){t.Fatal("budget exceeded");return "",nil})
	want:=[]string{"Collected","NoData","Unavailable","Failed","Partial","Failed","Partial","Partial"}
	for i,status:=range want{if c.results[i].Status!=status{t.Fatalf("result %d: %+v",i,c.results[i])}}
	if c.total!=12{t.Fatalf("expected 12 bytes, got %d",c.total)}
	if data,err:=os.ReadFile(filepath.Join(root,"ok.txt"));err!=nil||string(data)!="abc"{t.Fatal("original evidence lost")}
	if data,err:=os.ReadFile(filepath.Join(root,"partial.txt"));err!=nil||len(data)!=8{t.Fatal("partial output not retained")}
}

func TestLogTailAndUnsafeFiles(t *testing.T){
	root:=t.TempDir();source:=filepath.Join(root,"source.log");mustWrite(t,source,"0123456789")
	var log bytes.Buffer
	c:=collector{root:root,log:&log,cfg:config{MaxArtifact:8,MaxTotal:16,LogTail:4}}
	c.tail("log.tail",source)
	if c.results[0].Status!="Collected" || !strings.Contains(c.results[0].Detail,"offset=6"){t.Fatal(c.results[0])}
	if data,err:=os.ReadFile(filepath.Join(root,"log.tail"));err!=nil||string(data)!="6789"{t.Fatal("wrong tail")}
	link:=filepath.Join(root,"link")
	if err:=os.Symlink(source,link);err!=nil{t.Fatal(err)}
	if f,err:=openRegular(link);err==nil{f.Close();t.Fatal("followed symlink")}
	fifo:=filepath.Join(root,"fifo")
	if err:=syscall.Mkfifo(fifo,0600);err!=nil{t.Fatal(err)}
	if f,err:=openRegular(fifo);err==nil{f.Close();t.Fatal("opened FIFO")}
}

func TestAccountFieldsExcludePasswords(t *testing.T){
	root:=t.TempDir();p:=filepath.Join(root,"passwd");g:=filepath.Join(root,"group")
	mustWrite(t,p,"fixture:NEVER_COLLECT_PASSWORD:1000:1000:Personal:/home/fixture:/bin/sh\n")
	mustWrite(t,g,"fixture:NEVER_COLLECT_GROUP_PASSWORD:1000:member\n")
	var b bytes.Buffer
	if _,err:=collectAccountFiles(&b,p,g);err!=nil{t.Fatal(err)}
	if strings.Contains(b.String(),"NEVER_COLLECT") || strings.Contains(b.String(),"Personal"){t.Fatal("sensitive fields copied")}
	var count int
	if err:=scanJSONLines(&b,func(line []byte)error{var row map[string]any;if err:=json.Unmarshal(line,&row);err!=nil{return err};count++;return nil});err!=nil||count!=2{t.Fatalf("invalid account JSONL: %v count=%d",err,count)}
}

func TestSealAndArchive(t *testing.T){
	parent:=t.TempDir();root:=filepath.Join(parent,"evidence");if err:=os.Mkdir(root,0700);err!=nil{t.Fatal(err)}
	mustWrite(t,filepath.Join(root,".hidden"),"hidden evidence")
	mustWrite(t,filepath.Join(root,"acquisition.json"),"metadata")
	rows,err:=seal(root);if err!=nil{t.Fatal(err)}
	if len(rows)!=3||rows[0].Path!=".hidden"||rows[2].Path!=manifestName{t.Fatalf("invalid manifest: %+v",rows)}
	archive,err:=createVerifiedArchive(root,rows);if err!=nil{t.Fatal(err)}
	if err:=verifyArchive(archive,rows);err!=nil{t.Fatal(err)}
	if _,err:=os.Stat(filepath.Join(root,"acquisition.json"));err!=nil{t.Fatal("source removed")}
	data,err:=os.ReadFile(archive);if err!=nil{t.Fatal(err)};hash:=sha256.Sum256(data)
	side,err:=os.ReadFile(archive+".sha256");if err!=nil||!strings.HasPrefix(string(side),hex.EncodeToString(hash[:])){t.Fatal("incorrect archive digest")}
	if _,err:=createVerifiedArchive(root,rows);err==nil{t.Fatal("archive overwritten")}
}

func TestTamperPreventsPublication(t *testing.T){
	parent:=t.TempDir();root:=filepath.Join(parent,"evidence");if err:=os.Mkdir(root,0700);err!=nil{t.Fatal(err)}
	f:=filepath.Join(root,"fixture.txt");mustWrite(t,f,"before")
	rows,err:=seal(root);if err!=nil{t.Fatal(err)}
	mustWrite(t,f,"after")
	if _,err:=createVerifiedArchive(root,rows);err==nil{t.Fatal("tampered acquisition accepted")}
	if _,err:=os.Stat(root+".zip");!os.IsNotExist(err){t.Fatal("unverified archive published")}
	if _,err:=os.Stat(root+".zip.partial");err!=nil{t.Fatal("partial archive not retained")}
	if data,err:=os.ReadFile(f);err!=nil||string(data)!="after"{t.Fatal("source removed")}
}

func TestUnexpectedEvidencePreventsPublication(t *testing.T){
	parent:=t.TempDir();root:=filepath.Join(parent,"evidence");if err:=os.Mkdir(root,0700);err!=nil{t.Fatal(err)}
	mustWrite(t,filepath.Join(root,"fixture.txt"),"before")
	rows,err:=seal(root);if err!=nil{t.Fatal(err)}
	mustWrite(t,filepath.Join(root,"unexpected.txt"),"new")
	if _,err:=createVerifiedArchive(root,rows);err==nil{t.Fatal("unmanifested file accepted")}
	if _,err:=os.Stat(root+".zip");!os.IsNotExist(err){t.Fatal("unverified archive published")}
}

func TestProfilesAndCancellation(t *testing.T) {
	q,_,err:=parseArgs([]string{"--profile","quick"},io.Discard)
	if err!=nil||!q.SkipLogs||q.MaxTotal!=64*mib||q.CommandLines {t.Fatalf("%+v %v",q,err)}
	d,_,err:=parseArgs([]string{"--profile","deep","--max-total-mib","12"},io.Discard)
	if err!=nil||d.MaxTotal!=12*mib||d.LogHours!=168||d.CommandLines {t.Fatalf("%+v %v",d,err)}
	if _,_,err:=parseArgs([]string{"--profile","bad"},io.Discard);err==nil{t.Fatal("invalid profile")}
	ctx,cancel:=context.WithCancel(context.Background());cancel()
	var log bytes.Buffer
	c:=collector{root:t.TempDir(),cfg:q,log:&log,ctx:ctx}
	c.capture("never.txt","fixture",func(w io.Writer)(string,error){t.Fatal("collector ran after cancellation");return "",nil})
	if len(c.results)!=1||c.results[0].Status!="Partial"{t.Fatal(c.results)}
}

func TestSocketOwnerFixture(t *testing.T){
    root:=t.TempDir()
    for _,p:=range []string{"self/ns","12/ns","12/fd","13/ns","13/fd"}{
        if err:=os.MkdirAll(filepath.Join(root,p),0700);err!=nil{t.Fatal(err)}
    }
    for _,row:=range [][2]string{{"self/ns/net","net:[123]"},{"12/ns/net","net:[123]"},{"13/ns/net","net:[456]"},{"12/fd/0","socket:[987]"},{"12/fd/1","socket:[987]"},{"12/fd/2","/private/path"},{"13/fd/0","socket:[999]"}}{
        if err:=os.Symlink(row[1],filepath.Join(root,row[0]));err!=nil{t.Fatal(err)}
    }
    // stat field 3 plus fields 4..21, then field 22 (starttime).
    mustWrite(t,filepath.Join(root,"12/stat"),"12 (synthetic name) S "+strings.Repeat("0 ",18)+"42 0")
    var out bytes.Buffer
    _,err:=collectSocketOwners(context.Background(),root,&out,10,100)
    if err!=nil{t.Fatal(err)}
    var row socketOwner
    if err:=json.Unmarshal(out.Bytes(),&row);err!=nil{t.Fatal(err)}
    if row.PID!=12||row.Inode!="987"||row.StartTicks!="42"||row.Namespace!="net:[123]"{t.Fatalf("bad row: %+v",row)}
    if strings.Contains(out.String(),"/private/path")||strings.Contains(out.String(),"999"){t.Fatal("unrelated fd metadata emitted")}
    if _,err:=collectSocketOwners(context.Background(),root,io.Discard,10,1);!errors.Is(err,errIncomplete){t.Fatal("FD cap not applied")}
}

func TestIndividualArtifactCatalog(t *testing.T) {
 root:=t.TempDir()
 mustWrite(t,filepath.Join(root,"fixture.txt"),"synthetic text")
 rows,err:=sealWithCatalog(root,[]artifactResult{{Artifact:"fixture.txt",Status:"Collected"}})
 if err!=nil {t.Fatal(err)}
 if len(rows)!=3 {t.Fatalf("expected file, catalog and manifest: %v",rows)}
 data,err:=os.ReadFile(filepath.Join(root,catalogName));if err!=nil{t.Fatal(err)}
 var result struct {Schema string `json:"schema"`; Artifacts []catalogEntry `json:"artifacts"`}
 if err:=json.Unmarshal(data,&result);err!=nil{t.Fatal(err)}
 if result.Schema!="artifacthog.artifact_catalog/1" || len(result.Artifacts)!=1 || result.Artifacts[0].Status!="Collected" || result.Artifacts[0].Format!="text" || !result.Artifacts[0].ReviewRequired {t.Fatalf("bad catalog: %+v",result)}
 expected:=sha256.Sum256([]byte("synthetic text"))
 if result.Artifacts[0].SHA256!=hex.EncodeToString(expected[:]) {t.Fatal("catalog hash mismatch")}
 if _,err:=createVerifiedArchive(root,rows);err!=nil{t.Fatal(err)}
 cfg,_,err:=parseArgs([]string{"--artifacts-only"},io.Discard)
 if err!=nil||!cfg.SkipArchive {t.Fatal("artifact-only alias not enabled")}
}
