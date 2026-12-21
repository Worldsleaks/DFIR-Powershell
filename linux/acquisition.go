package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var errLimit = errors.New("acquisition byte limit reached")
var errIncomplete = errors.New("incomplete acquisition")

type artifactResult struct {
	Artifact, Source, Status, StartedUtc, EndedUtc string
	Bytes int64
	Detail string
}

type collector struct {
	root string
	ctx context.Context
	cfg config
	log io.Writer
	logErr error
	total int64
	results []artifactResult
}

func (c *collector) note(message string) {
	message = strings.NewReplacer("\r"," ", "\n"," ").Replace(message)
	if _,err := fmt.Fprintf(c.log,"%s %s\n",utc(),message); err != nil && c.logErr==nil { c.logErr=err }
}

func (c *collector) result(r artifactResult) {
	r.EndedUtc=utc()
	c.results=append(c.results,r)
	c.note(fmt.Sprintf("[%s] %s (%d bytes) %s",r.Status,r.Artifact,r.Bytes,r.Detail))
	fmt.Printf("[%s] %s\n",r.Status,r.Artifact)
}

func (c *collector) skip(name,source,status,detail string) {
	if c.ctx!=nil && c.ctx.Err()!=nil {status="Partial";detail=joinDetail(detail,c.ctx.Err().Error())}
	c.result(artifactResult{Artifact:name,Source:source,Status:status,Detail:detail,StartedUtc:utc()})
}

type cappedWriter struct {
	w io.Writer
	ctx context.Context
	max, n int64
	truncated bool
}
func (w *cappedWriter) Write(p []byte)(int,error){
	if w.ctx!=nil && w.ctx.Err()!=nil {return 0,w.ctx.Err()}
	if int64(len(p)) > w.max-w.n {
		w.truncated=true
		allowed := int(w.max-w.n)
		if allowed < 0 { allowed=0 }
		n,err:=w.w.Write(p[:allowed]); w.n+=int64(n)
		if err!=nil { return n,err }
		if n!=allowed { return n,io.ErrShortWrite }
		return n,errLimit
	}
	n,err:=w.w.Write(p); w.n+=int64(n)
	if err==nil && n!=len(p) { err=io.ErrShortWrite }
	return n,err
}

type acquireFn func(io.Writer)(string,error)

func (c *collector) capture(name,source string,fn acquireFn) {
	r:=artifactResult{Artifact:name,Source:source,StartedUtc:utc(),Status:"Failed"}
	if c.ctx!=nil && c.ctx.Err()!=nil {c.skip(name,source,"Partial",c.ctx.Err().Error());return}
	if !filepath.IsLocal(name) || filepath.Clean(name)!=name {
		r.Detail="invalid internal evidence path"; c.result(r); return
	}
	remaining:=c.cfg.MaxTotal-c.total
	if remaining <= 0 {
		r.Status="Partial"; r.Detail="total collection byte budget exhausted"; c.result(r); return
	}
	limit:=c.cfg.MaxArtifact
	if limit>remaining { limit=remaining }
	path:=filepath.Join(c.root,name)
	if err:=os.MkdirAll(filepath.Dir(path),0700); err!=nil {
		r.Detail=err.Error(); c.result(r); return
	}
	f,err:=createPrivate(path)
	if err!=nil { r.Detail=err.Error(); c.result(r); return }
	w:=&cappedWriter{w:f,max:limit,ctx:c.ctx}
	detail,acqErr:=fn(w)
	if c.ctx!=nil && c.ctx.Err()!=nil {acqErr=errors.Join(errIncomplete,c.ctx.Err(),acqErr)}
	syncErr:=f.Sync()
	closeErr:=f.Close()
	r.Bytes=w.n
	c.total+=w.n
	r.Detail=detail
	if acqErr!=nil { r.Detail=joinDetail(r.Detail,acqErr.Error()) }
	if syncErr!=nil || closeErr!=nil {
		r.Detail=joinDetail(r.Detail,fmt.Sprintf("write/close: %v %v",syncErr,closeErr))
		r.Status="Failed"
	} else if w.truncated || errors.Is(acqErr,errLimit) || errors.Is(acqErr,errIncomplete) {
		r.Status="Partial"
	} else if acqErr!=nil {
		switch {
		case w.n>0: r.Status="Partial"
		case errors.Is(acqErr,fs.ErrNotExist): r.Status="Unavailable"
		default: r.Status="Failed"
		}
	} else if w.n==0 {
		r.Status="NoData"
	} else {
		r.Status="Collected"
	}
	c.result(r)
}

func joinDetail(a,b string) string {
	if a=="" { return b }; if b=="" { return a }; return a+"; "+b
}

// Never follow a final-component symlink or block on a FIFO/device. Procfs
// regular pseudo-files are accepted even though their reported size is zero.
func openRegular(path string)(*os.File,error){
	initial,err:=os.Lstat(path)
	if err!=nil { return nil,err }
	if !initial.Mode().IsRegular() { return nil,fmt.Errorf("not a regular file (symlinks are not followed): %s",path) }
	fd,err:=syscall.Open(path,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
	if err!=nil { return nil,&os.PathError{Op:"open",Path:path,Err:err} }
	f:=os.NewFile(uintptr(fd),path)
	st,err:=f.Stat()
	if err!=nil { f.Close(); return nil,err }
	if !st.Mode().IsRegular() || !os.SameFile(initial,st) { f.Close(); return nil,fmt.Errorf("not a stable regular file: %s",path) }
	return f,nil
}

func readSmall(path string,max int64)([]byte,error) {
	f,err:=openRegular(path)
	if err!=nil { return nil,err }
	defer f.Close()
	data,err:=io.ReadAll(io.LimitReader(f,max+1))
	if err!=nil { return nil,err }
	if int64(len(data))>max { return nil,errLimit }
	return data,nil
}

func (c *collector) file(name,source string){
	if _,err:=os.Lstat(source); errors.Is(err,fs.ErrNotExist) {
		c.skip(name,source,"Unavailable","source not present"); return
	}
	c.capture(name,source,func(w io.Writer)(string,error){
		f,err:=openRegular(source)
		if err!=nil { return "",err }
		defer f.Close()
		before,err:=f.Stat();if err!=nil{return "",err}
		n,err:=io.Copy(w,f)
		detail:="live snapshot; not a point-in-time image"
		if err!=nil{return detail,err}
		after,err:=f.Stat();if err!=nil{return detail,err}
		// procfs pseudo-files commonly report size zero; do not compare their
		// logical output length with st_size. Ordinary files must stay stable.
		if before.Size()>0 && (n!=before.Size() || before.Size()!=after.Size() || !before.ModTime().Equal(after.ModTime())){
			return joinDetail(detail,"source changed or length differed while reading"),errIncomplete
		}
		return detail,nil
	})
}

func (c *collector) tail(name,source string){
	if c.cfg.SkipLogs { c.skip(name,source,"Skipped","logs disabled by operator"); return }
	if _,err:=os.Lstat(source); errors.Is(err,fs.ErrNotExist) {
		c.skip(name,source,"Unavailable","log not present"); return
	}
	c.capture(name,source,func(w io.Writer)(string,error){
		f,err:=openRegular(source); if err!=nil { return "",err }; defer f.Close()
		before,err:=f.Stat(); if err!=nil { return "",err }
		start:=before.Size()-c.cfg.LogTail; if start<0 { start=0 }
		length:=before.Size()-start
		if _,err=f.Seek(start,io.SeekStart); err!=nil { return "",err }
		n,err:=io.CopyN(w,f,length)
		detail:=fmt.Sprintf("bounded tail: source size=%d offset=%d requested=%d read=%d; no rotated files",before.Size(),start,length,n)
		if err!=nil { return detail,err }
		after,err:=f.Stat(); if err!=nil { return detail,err }
		// Appends beyond the original boundary are normal on a live server.
		// A truncation during acquisition, however, makes completeness uncertain.
		if after.Size()<before.Size() { return joinDetail(detail,"source shrank during read"),errIncomplete }
		if !after.ModTime().Equal(before.ModTime()) { detail=joinDetail(detail,"source modified during live acquisition") }
        if start>0 { return joinDetail(detail,"earlier bytes excluded; first line may be incomplete"),errIncomplete }
		return detail,nil
	})
}

var trustedDirs=[]string{"/usr/sbin","/usr/bin","/sbin","/bin"}
func commandPath(name string) string {
	for _,dir:=range trustedDirs {
		path:=filepath.Join(dir,name)
		if st,err:=os.Stat(path); err==nil && st.Mode().IsRegular() && st.Mode().Perm()&0111!=0 { return path }
	}
	return ""
}
type lineCounter struct { w io.Writer; lines int }
func (l *lineCounter) Write(p []byte)(int,error){
    n,err:=l.w.Write(p);l.lines+=bytes.Count(p[:n],[]byte{'\n'});return n,err
}

type cappedBuffer struct{ buf bytes.Buffer }
func (b *cappedBuffer) Write(p []byte)(int,error){
	n:=len(p); remain:=4096-b.buf.Len()
	if remain>0 { if len(p)>remain { p=p[:remain] }; _,_=b.buf.Write(p) }
	return n,nil
}
func (b *cappedBuffer) String() string { return b.buf.String() }

func (c *collector) command(name,tool string,args ...string){
	path:=commandPath(tool)
	source:=strings.Join(append([]string{tool},args...)," ")
	if path=="" { c.skip(name,source,"Unavailable","command not found in system directories"); return }
	c.capture(name,source,func(w io.Writer)(string,error){
		parent:=c.ctx;if parent==nil {parent=context.Background()}
		ctx,cancel:=context.WithTimeout(parent,c.cfg.Timeout)
		defer cancel()
		cmd:=exec.CommandContext(ctx,path,args...)
		cmd.Env=[]string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin","LANG=C","LC_ALL=C","SYSTEMD_PAGER=cat","SYSTEMD_COLORS=0","SYSTEMD_PAGERSECURE=1","HOME=/","PAGER=cat"}
		cmd.Dir="/"
		counter:=&lineCounter{w:w}
        cmd.Stdout=counter
		var stderr cappedBuffer
		cmd.Stderr=&stderr
		cmd.WaitDelay=2*time.Second
		// Kill a single isolated process group on timeout, including descendants.
		cmd.SysProcAttr=&syscall.SysProcAttr{Setpgid:true}
		cmd.Cancel=func()error{
			err:=syscall.Kill(-cmd.Process.Pid,syscall.SIGKILL)
			if errors.Is(err,syscall.ESRCH) { return os.ErrProcessDone }; return err
		}
		err:=cmd.Run()
		detail:=strings.TrimSpace(stderr.String())
		if ctx.Err()!=nil { return joinDetail(detail,"command timed out"),ctx.Err() }
        if tool=="journalctl" && counter.lines>=c.cfg.JournalLines && err==nil{ return joinDetail(detail,"journal record limit reached; older records may be excluded"),errIncomplete }
		return detail,err
	})
}

func writeStatuses(root string,rows []artifactResult)error{
	f,err:=createPrivate(filepath.Join(root,"acquisition-status.csv"))
	if err!=nil { return err }; defer f.Close()
	w:=csv.NewWriter(f)
	if err:=w.Write([]string{"Artifact","Source","Status","StartedUtc","EndedUtc","Bytes","Detail"}); err!=nil { return err }
	for _,r:=range rows {
		if err:=w.Write([]string{r.Artifact,r.Source,r.Status,r.StartedUtc,r.EndedUtc,strconv.FormatInt(r.Bytes,10),safeCSVDetail(r.Detail)}); err!=nil { return err }
	}
	w.Flush(); if err:=w.Error(); err!=nil { return err }
	if err:=f.Sync(); err!=nil { return err }; return f.Close()
}

// Protect spreadsheet viewers from formula-like tool stderr; the unmodified detail remains in ArtifactHog.log.
func safeCSVDetail(s string) string {
	trimmed:=strings.TrimLeft(s," \t\r\n")
	if len(trimmed)>0 && strings.ContainsRune("=+-@",rune(trimmed[0])) { return "'"+s }; return s
}
