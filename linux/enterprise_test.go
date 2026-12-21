package main

import (
    "bytes"
    "context"
    "io"
    "os"
    "path/filepath"
    "strings"
    "testing"
    "time"
)
func TestRotationsBounded(t *testing.T){
    d:=t.TempDir();base:=filepath.Join(d,"auth.log")
    for _,suffix:=range []string{"",".1",".2.gz",".3",".bak","-20251230.gz"}{mustWrite(t,base+suffix,"synthetic")}
    if err:=os.Symlink(base,base+".4");err!=nil{t.Fatal(err)}
    paths,limited,err:=rotationNames(base,2)
    if err!=nil||!limited||len(paths)!=2||paths[0]!=base+".1"||paths[1]!=base+".2.gz"{t.Fatalf("%v %v %v",paths,limited,err)}
}
func TestCPUSampleAndUnitFields(t *testing.T){
    fields:=make([]string,20);for i:=range fields{fields[i]="0"}
    fields[0]="S";fields[11]="20";fields[12]="4";fields[19]="100"
    stat:="1 (fixture name) "+strings.Join(fields," ")
    r,err:=cpuStat([]byte(stat));if err!=nil||r.start!=100||r.user!=20||r.system!=4{t.Fatalf("%+v %v",r,err)}
    d:=t.TempDir();if err:=os.Mkdir(filepath.Join(d,"1"),0700);err!=nil{t.Fatal(err)}
    mustWrite(t,filepath.Join(d,"1","stat"),stat)
    var b bytes.Buffer
    if _,err:=collectProcessCPU(context.Background(),d,&b,10,time.Millisecond);err!=nil||!strings.Contains(b.String(),"\"user_ticks_delta\":\"0\""){t.Fatalf("%s %v",b.String(),err)}
    got:=unitDirectives([]byte("User=fixture\nRestart=always\nEnvironment=SECRET\nExecStart=/bin/example --secret\n"))
    if len(got)!=2||got["User"][0]!="fixture"{t.Fatalf("%v",got)}
}

func TestIncidentProfilesAndMetadata(t *testing.T){
    cfg,_,err:=parseArgs([]string{"--profile=quick","--incident-profile=cryptomining"},&bytes.Buffer{})
    if err!=nil || !cfg.ArtifactGroups["filesystem"] || cfg.Profile!="quick" || cfg.CommandLines || cfg.IncludeWebLogs {t.Fatalf("invalid policy: %+v %v",cfg,err)}
    for _,profile:=range []string{"container-incident","lateral-movement","data-exfiltration","insider-threat"}{
        cfg,_,err:=parseArgs([]string{"--incident-profile="+profile},io.Discard)
        if err!=nil || !cfg.ArtifactGroups["filesystem"] || cfg.CommandLines || cfg.IncludeWebLogs || cfg.IncludeAppLogs{t.Fatalf("invalid adaptive profile %s: %v",profile,err)}
        if profile=="container-incident" && !cfg.ArtifactGroups["applications"]{t.Fatal("missing container application group")}
        if profile!="container-incident" && !cfg.ArtifactGroups["sessions"]{t.Fatal("missing sessions group")}
    }
    for _,args:=range [][]string{{"--incident-profile=custom"},{"--artifact-groups=filesystem"},{"--incident-profile=custom","--artifact-groups=../"},{"--include-web-logs"}}{
        if _,_,err:=parseArgs(args,&bytes.Buffer{});err==nil{t.Fatalf("accepted invalid options: %v",args)}
    }
    dir:=t.TempDir()
    mustWrite(t,filepath.Join(dir,"one"),"NEVER_READ_CONTENT")
    mustWrite(t,filepath.Join(dir,"two"),"synthetic")
    out:=&bytes.Buffer{}
    if _,err:=collectDirectoryMetadata(context.Background(),dir,out,1);err!=errIncomplete{t.Fatalf("expected cap: %v",err)}
    if strings.Contains(out.String(),"NEVER_READ_CONTENT"){t.Fatal("file content collected")}
    for _,field:=range []string{"ctime_utc","atime_utc","inode","device","hard_links"}{
        if !strings.Contains(out.String(),"\""+field+"\""){t.Fatalf("missing metadata %s",field)}
    }
    link:=filepath.Join(t.TempDir(),"link")
    if err:=os.Symlink(dir,link);err!=nil{t.Fatal(err)}
    if _,err:=collectDirectoryMetadata(context.Background(),link,out,3);err==nil{t.Fatal("followed directory link")}
}

func TestRuntimeHints(t *testing.T){
    for value,expected:=range map[string]string{"0::/kubepods/besteffort":"kubernetes","0::/system.slice/docker-abc.scope":"docker","0::/libpod-abcd.scope":"podman","0::/system.slice/service":"unknown","0::/cri-containerd-abcd.scope":"containerd"}{
        if got:=runtimeHint(value);got!=expected{t.Fatalf("%s: %s != %s",value,got,expected)}
    }
}

func TestApplicationOptInAndDiscovery(t *testing.T) {
    if _,_,err:=parseArgs([]string{"--include-app-logs"},io.Discard);err==nil{t.Fatal("application logs require explicit group")}
    c,_,err:=parseArgs([]string{"--incident-profile","custom","--artifact-groups","applications","--include-app-logs"},io.Discard)
    if err!=nil || !c.IncludeAppLogs || !c.ArtifactGroups["applications"]{t.Fatalf("invalid explicit policy: %v",err)}
    dir:=t.TempDir()
    for _,name:=range []string{"postgresql-16-main.log","postgresql-15-custom.log","unrelated.txt","postgresql-16-main.log.1"} {
        if err:=os.WriteFile(filepath.Join(dir,name),[]byte("synthetic"),0600);err!=nil{t.Fatal(err)}
    }
    paths,limited,err:=postgresLogs(dir,16)
    if err!=nil || limited || len(paths)!=2{t.Fatalf("unexpected discovery: count=%d limited=%v error=%v",len(paths),limited,err)}
    _,limited,err=postgresLogs(dir,1)
    if err!=nil || !limited{t.Fatal("discovery cap not reported")}
}
