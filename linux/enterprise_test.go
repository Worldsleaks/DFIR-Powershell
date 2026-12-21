package main

import (
    "bytes"
    "context"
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
