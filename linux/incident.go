package main

import (
    "context"
    "encoding/json"
    "errors"
    "fmt"
    "io"
    "os"
    "path/filepath"
    "strconv"
    "strings"
    "syscall"
    "time"
)

func incidentGroups(profile, custom string)(map[string]bool,error){
    result:=map[string]bool{}
    switch profile {
    case "general":
    case "cryptomining","ransomware":result["filesystem"]=true
    case "container-incident":result["filesystem"]=true;result["applications"]=true
    case "ssh-intrusion","lateral-movement","data-exfiltration","insider-threat":result["sessions"]=true;result["filesystem"]=true
    case "web-compromise":result["web"]=true;result["filesystem"]=true
    case "custom":
        if custom=="" {return nil,errors.New("custom incident profile requires artifact groups")}
        for _,group:=range strings.Split(custom,","){
            if group!="filesystem" && group!="sessions" && group!="web" && group!="applications"{return nil,errors.New("unknown artifact group")}
            if result[group]{return nil,errors.New("duplicate artifact group")}
            result[group]=true
        }
        return result,nil
    default:return nil,errors.New("unknown incident profile")
    }
    if custom!=""{return nil,errors.New("artifact groups require custom incident profile")}
    return result,nil
}

func(c *collector)collectCPU(){
    if c.cfg.Profile!="quick" || c.cfg.IncidentProfile=="cryptomining" {
        c.capture("system/process-cpu.jsonl","two bounded procfs CPU tick snapshots",func(w io.Writer)(string,error){
            return collectProcessCPU(c.ctx,"/proc",w,c.cfg.MaxProcesses,time.Second)
        })
    }else{c.skip("system/process-cpu.jsonl","/proc/[pid]/stat","Skipped","Quick: second CPU snapshot excluded")}
}

// Shallow metadata only. Never read file contents, recurse or follow a final
// directory symlink. Directory mutation may be reflected in the live snapshot.
func collectDirectoryMetadata(ctx context.Context,root string,w io.Writer,limit int)(string,error){
    fd,err:=syscall.Open(root,syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC,0)
    if err!=nil{return "",err}
    f:=os.NewFile(uintptr(fd),root);defer f.Close()
    enc:=json.NewEncoder(w)
    entries,err:=f.ReadDir(limit+1)
    if err!=nil && !errors.Is(err,io.EOF){return "",err}
    partial:=len(entries)>limit
    if partial{entries=entries[:limit]}
    skipped:=0
    for _,entry:=range entries{
        if ctx!=nil && ctx.Err()!=nil{return "directory snapshot cancelled",errIncomplete}
        // Info is lstat-style; no target contents or recursion.
        info,err:=entry.Info()
        if err!=nil{skipped++;continue}
        row:=map[string]any{"path":filepath.Join(root,entry.Name()),"size":info.Size(),"mode":info.Mode().String(),"mtime_utc":info.ModTime().UTC().Format(time.RFC3339Nano),"kind":"file_metadata"}
        if st,ok:=info.Sys().(*syscall.Stat_t);ok{
            row["uid"]=st.Uid;row["gid"]=st.Gid;row["inode"]=st.Ino;row["device"]=uint64(st.Dev);row["hard_links"]=uint64(st.Nlink)
            row["ctime_utc"]=time.Unix(int64(st.Ctim.Sec),int64(st.Ctim.Nsec)).UTC().Format(time.RFC3339Nano)
            row["atime_utc"]=time.Unix(int64(st.Atim.Sec),int64(st.Atim.Nsec)).UTC().Format(time.RFC3339Nano)
        }
        if err=enc.Encode(row);err!=nil{return "",err}
    }
    detail:=fmt.Sprintf("shallow live metadata, entries=%d, unreadable=%d, limit=%d",len(entries),skipped,limit)
    if partial || skipped>0{return detail,errIncomplete}
    return detail,nil
}

func(c *collector)collectIncident(){
    for _,entry:=range []struct{name,path string}{{"tmp","/tmp"},{"var-tmp","/var/tmp"},{"dev-shm","/dev/shm"}}{
        name:="filesystem/"+entry.name+".jsonl"
        if !c.cfg.ArtifactGroups["filesystem"]{c.skip(name,entry.path,"Skipped","incident filesystem group not selected");continue}
        if _,err:=os.Lstat(entry.path);os.IsNotExist(err){c.skip(name,entry.path,"Unavailable","directory missing");continue}
        c.capture(name,entry.path,func(w io.Writer)(string,error){
            return collectDirectoryMetadata(c.ctx,entry.path,w,5000)
        })
    }
    if c.cfg.ArtifactGroups["sessions"] && !c.cfg.SkipLogs{
        c.command("logs/failed-logins.txt","lastb","-n",strconv.Itoa(200))
    }else{c.skip("logs/failed-logins.txt","lastb","Skipped","sessions group or logs disabled")}
    for _,source:=range []string{"/var/log/nginx/access.log","/var/log/nginx/error.log","/var/log/apache2/access.log","/var/log/apache2/error.log","/var/log/httpd/access_log","/var/log/httpd/error_log"}{
        name:="logs/web/"+strings.ReplaceAll(strings.TrimPrefix(source,"/var/log/"),"/","_")+".tail"
        if !c.cfg.ArtifactGroups["web"] || !c.cfg.IncludeWebLogs{c.skip(name,source,"Skipped","web group and explicit web logs opt-in required");continue}
        c.tail(name,source)
        if !c.cfg.SkipLogs && c.cfg.Profile!="quick"{
            cap:=2;if c.cfg.Profile=="deep"{cap=7}
            c.collectRotated(source,cap)
        }
    }
}
