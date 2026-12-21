package main

import (
    "context"
    "encoding/json"
    "fmt"
    "io"
    "os"
    "path/filepath"
    "sort"
    "strconv"
    "strings"
)

type socketOwner struct {
    PID int `json:"pid"`
    Inode string `json:"inode"`
    StartTicks string `json:"start_ticks_since_boot"`
    Namespace string `json:"net_namespace"`
}

func numericLink(value,prefix string)(string,bool){
    if !strings.HasPrefix(value,prefix+"[")||!strings.HasSuffix(value,"]"){return "",false}
    raw:=strings.TrimSuffix(strings.TrimPrefix(value,prefix+"["),"]")
    n,err:=strconv.ParseUint(raw,10,64)
    if err!=nil||n==0||strconv.FormatUint(n,10)!=raw{return "",false}
    return raw,true
}

func procStartTicks(root string)(string,error){
    data,err:=readSmall(filepath.Join(root,"stat"),64*1024)
    if err!=nil{return "",err}
    i:=strings.LastIndex(string(data),")")
    if i<0{return "",fmt.Errorf("invalid proc stat")}
    f:=strings.Fields(string(data[i+1:]))
    if len(f)<=19{return "",fmt.Errorf("short proc stat")}
    n,err:=strconv.ParseUint(f[19],10,64)
    if err!=nil{return "",err}
    return strconv.FormatUint(n,10),nil
}

func collectSocketOwners(ctx context.Context,proc string,w io.Writer,maxPIDs,maxFDs int)(string,error){
    if ctx==nil{ctx=context.Background()}
    namespace,err:=os.Readlink(filepath.Join(proc,"self","ns","net"))
    if err!=nil{return "",err}
    if _,ok:=numericLink(namespace,"net:");!ok{return "",fmt.Errorf("invalid current network namespace")}
    entries,err:=os.ReadDir(proc)
    if err!=nil{return "",err}
    enc:=json.NewEncoder(w)
    pids,fds,written,omitted,other:=0,0,0,0,0
    detail:=func()string{return fmt.Sprintf("PIDs=%d FDs=%d associations=%d unavailable/changed=%d other namespaces=%d; non-atomic candidate snapshots only",pids,fds,written,omitted,other)}
    for _,entry:=range entries{
        if ctx.Err()!=nil{return detail(),ctx.Err()}
        pid,e:=strconv.Atoi(entry.Name());if e!=nil||pid<=0||!entry.IsDir(){continue}
        if pids>=maxPIDs||fds>=maxFDs{return detail(),errIncomplete}
        pids++
        root:=filepath.Join(proc,entry.Name())
        ns,e:=os.Readlink(filepath.Join(root,"ns","net"))
        if e!=nil{omitted++;continue}
        if ns!=namespace{other++;continue}
        start,e:=procStartTicks(root);if e!=nil{omitted++;continue}
        dir,e:=os.Open(filepath.Join(root,"fd"));if e!=nil{omitted++;continue}
        inodes:=map[string]bool{}
        processFDs:=0;partial:=false
        for{
            if ctx.Err()!=nil{dir.Close();return detail(),ctx.Err()}
            if fds>=maxFDs||processFDs>=4096{partial=true;break}
            batch,readErr:=dir.ReadDir(128)
            for _,fd:=range batch{
                if fds>=maxFDs||processFDs>=4096{partial=true;break}
                fds++;processFDs++
                if _,e:=strconv.ParseUint(fd.Name(),10,32);e!=nil{continue}
                target,e:=os.Readlink(filepath.Join(root,"fd",fd.Name()))
                if e!=nil{partial=true;continue}
                if inode,ok:=numericLink(target,"socket:");ok{inodes[inode]=true}
            }
            if fds>=maxFDs||processFDs>=4096{partial=true;break}
            if readErr==io.EOF{break}
            if readErr!=nil{partial=true;break}
        }
        dir.Close()
        if partial{omitted++}
        end,e:=procStartTicks(root);endNS,nsErr:=os.Readlink(filepath.Join(root,"ns","net"))
        if e!=nil||nsErr!=nil||start!=end||endNS!=namespace{omitted++;continue}
        keys:=make([]string,0,len(inodes))
        for inode:=range inodes{keys=append(keys,inode)}
        sort.Strings(keys)
        for _,inode:=range keys{
            if e:=enc.Encode(socketOwner{pid,inode,start,namespace});e!=nil{return detail(),e}
            written++
        }
        if fds>=maxFDs{return detail(),errIncomplete}
    }
    if omitted>0{return detail(),errIncomplete}
    return detail(),nil
}
