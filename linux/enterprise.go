// Bounded enterprise triage extensions. No configuration execution or arbitrary paths.
package main

import (
    "errors"
    "syscall"
    "context"
    "encoding/json"
    "fmt"
    "io"
    "os"
    "path/filepath"
    "regexp"
    "sort"
    "strconv"
    "strings"
    "time"
)

var numericRotation=regexp.MustCompile(`^\.([1-9][0-9]{0,2})(\.gz)?$`)
var dateRotation=regexp.MustCompile(`^[-.]([0-9]{8})(\.gz)?$`)
func rotationNames(source string,limit int)([]string,bool,error){
    dir,base:=filepath.Dir(source),filepath.Base(source)
    // Avoid unbounded enumeration on hostile or very large log directories.
    fd,err:=syscall.Open(dir,syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC,0)
    if err!=nil{return nil,false,err}
    f:=os.NewFile(uintptr(fd),dir);defer f.Close()
    entries,err:=f.ReadDir(10001);if err!=nil && !errors.Is(err,io.EOF){return nil,false,err}
    enumerationLimited:=len(entries)>10000
    if enumerationLimited {entries=entries[:10000]}
    type item struct{name string; order int; modified time.Time}
    var matches []item
    unreadable:=false
    for _,entry:=range entries{
        if !strings.HasPrefix(entry.Name(),base) {continue}
        suffix:=strings.TrimPrefix(entry.Name(),base)
        n:=numericRotation.FindStringSubmatch(suffix)
        d:=dateRotation.FindStringSubmatch(suffix)
        if n==nil && d==nil {continue}
        info,e:=entry.Info();if e!=nil{unreadable=true;continue}
        if !info.Mode().IsRegular(){continue}
        rank:=1000
        if n!=nil {rank,_=strconv.Atoi(n[1])}
        matches=append(matches,item{entry.Name(),rank,info.ModTime()})
    }
    sort.Slice(matches,func(i,j int)bool{
        if matches[i].order!=matches[j].order{return matches[i].order<matches[j].order}
        if !matches[i].modified.Equal(matches[j].modified){return matches[i].modified.After(matches[j].modified)}
        return matches[i].name<matches[j].name
    })
    limited:=enumerationLimited || unreadable || len(matches)>limit
    if len(matches)>limit{matches=matches[:limit]}
    names:=make([]string,0,len(matches))
    for _,m:=range matches{names=append(names,filepath.Join(dir,m.name))}
    return names,limited,nil
}
func (c *collector) collectRotated(source string,limit int){
    label:=strings.ReplaceAll(strings.TrimPrefix(source,"/var/log/"),"/","_")
    coverage:=filepath.Join("logs","rotated",label+".coverage")
    paths,limited,err:=rotationNames(source,limit)
    if err!=nil{c.skip(coverage,source,"Unavailable","rotation enumeration failed");return}
    if len(paths)==0{if limited{c.skip(coverage,source,"Partial","rotation enumeration incomplete")}else{c.skip(coverage,source,"NoData","no supported numeric/date rotations")};return}
    if limited{c.skip(coverage,source,"Partial",fmt.Sprintf("rotation count cap=%d",limit))}
    for _,path:=range paths{
        name:=filepath.Join("logs","rotated",strings.ReplaceAll(strings.TrimPrefix(path,"/var/log/"),"/","_"))
        // Never create a deliberately truncated gzip stream.
        info,err:=os.Lstat(path)
        if err!=nil{c.skip(name,path,"Unavailable","rotation disappeared");continue}
        if info.Size()>c.cfg.MaxArtifact || info.Size()>c.cfg.MaxTotal-c.total{
            c.skip(name,path,"Partial","rotation exceeds remaining byte budget; original not copied");continue
        }
        c.file(name,path)
    }
}

type cpuSample struct{ start, user, system uint64 }
func cpuStat(data []byte)(cpuSample,error){
    var r cpuSample
    i:=strings.LastIndex(string(data),")");if i<0{return r,fmt.Errorf("invalid proc stat")}
    f:=strings.Fields(string(data[i+1:]));if len(f)<=19{return r,fmt.Errorf("short proc stat")}
    var err error
    r.start,err=strconv.ParseUint(f[19],10,64);if err!=nil{return r,err}
    r.user,err=strconv.ParseUint(f[11],10,64);if err!=nil{return r,err}
    r.system,err=strconv.ParseUint(f[12],10,64);return r,err
}
func collectProcessCPU(ctx context.Context,root string,w io.Writer,max int,interval time.Duration)(string,error){
    if ctx==nil{ctx=context.Background()}
    entries,err:=os.ReadDir(root);if err!=nil{return "",err}
    first:=map[string]cpuSample{}; clocks:=map[string]time.Time{}; omitted:=0; considered:=0
    for _,entry:=range entries{
        if ctx.Err()!=nil{return "",ctx.Err()}
        pid,e:=strconv.Atoi(entry.Name());if e!=nil || pid<=0 || !entry.IsDir(){continue}
        if considered>=max{omitted++;break};considered++
        data,e:=readSmall(filepath.Join(root,entry.Name(),"stat"),64*1024);if e!=nil{omitted++;continue}
        sample,e:=cpuStat(data);if e!=nil{omitted++;continue}
        first[entry.Name()]=sample;clocks[entry.Name()]=time.Now()
    }
    timer:=time.NewTimer(interval);defer timer.Stop()
    select{case <-ctx.Done():return "",ctx.Err();case <-timer.C:}
    enc:=json.NewEncoder(w);written:=0
    for _,entry:=range entries{
        if ctx.Err()!=nil{return fmt.Sprintf("CPU observations=%d",written),ctx.Err()}
        pid:=entry.Name();a,ok:=first[pid];if !ok{continue}
        data,e:=readSmall(filepath.Join(root,pid,"stat"),64*1024);if e!=nil{omitted++;continue}
        b,e:=cpuStat(data)
        if e!=nil || a.start!=b.start || b.user<a.user || b.system<a.system{omitted++;continue}
        observation:=map[string]any{"pid":pid,"start_ticks_since_boot":strconv.FormatUint(a.start,10),
            "user_ticks_delta":strconv.FormatUint(b.user-a.user,10),"system_ticks_delta":strconv.FormatUint(b.system-a.system,10),
            "sample_elapsed_ms":time.Since(clocks[pid]).Milliseconds(),"observed_utc":utc()}
        if e=enc.Encode(observation);e!=nil{return "",e};written++
    }
    detail:=fmt.Sprintf("CPU observations=%d unavailable/changed/capped=%d; tick deltas, not percent CPU; same PID/start identity",written,omitted)
    if omitted>0{return detail,errIncomplete};return detail,nil
}

// Select low-risk static unit directives from bytes already used for inventory hashes.
// No expansion, execution, environment, arguments, or full unit contents.
var safeUnitValue=regexp.MustCompile(`^[A-Za-z0-9_./:@%+= ,*~-]{1,160}$`)
func unitDirectives(data []byte) map[string][]string{
    allowed:=map[string]bool{"Type":true,"User":true,"Group":true,"Restart":true,"WantedBy":true,"OnCalendar":true,"OnBootSec":true,"OnUnitActiveSec":true}
    result:=map[string][]string{}
    for _,line:=range strings.Split(string(data),"\n"){
        key,val,ok:=strings.Cut(strings.TrimSpace(line),"=");if !ok{continue}
        key=strings.TrimSpace(key);val=strings.TrimSpace(val)
        if allowed[key] && safeUnitValue.MatchString(val) && len(result[key])<8{result[key]=append(result[key],val)}
    }
    return result
}
