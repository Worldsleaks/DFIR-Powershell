package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func collectAll(c *collector) {
	// Volatile state first: use procfs even on minimal images without ps/ip/ss.
	c.capture("system/processes.jsonl","/proc/[pid] (selected metadata)",func(w io.Writer)(string,error){
		return collectProcesses(c.ctx,w,c.cfg.CommandLines,c.cfg.MaxProcesses)
	})
	for _,f:=range []struct{name,path string}{
		{"network/proc-tcp.txt","/proc/net/tcp"},{"network/proc-tcp6.txt","/proc/net/tcp6"},
		{"network/proc-udp.txt","/proc/net/udp"},{"network/proc-udp6.txt","/proc/net/udp6"},
		{"network/proc-unix.txt","/proc/net/unix"},{"network/proc-route.txt","/proc/net/route"},
		{"network/proc-ipv6-route.txt","/proc/net/ipv6_route"},{"network/proc-arp.txt","/proc/net/arp"},
		{"network/proc-dev.txt","/proc/net/dev"},{"system/boot-id.txt","/proc/sys/kernel/random/boot_id"},{"system/loadavg.txt","/proc/loadavg"},
		{"system/meminfo.txt","/proc/meminfo"},{"system/uptime.txt","/proc/uptime"},
		{"system/cpu-stat.txt","/proc/stat"},{"system/cpuinfo.txt","/proc/cpuinfo"},
		{"system/kernel-version.txt","/proc/version"},{"system/kernel-modules.txt","/proc/modules"},
		{"system/self-mountinfo.txt","/proc/self/mountinfo"},{"system/self-cgroup.txt","/proc/self/cgroup"},
		{"system/pid1-cgroup.txt","/proc/1/cgroup"},{"system/swaps.txt","/proc/swaps"},
	}{
		c.file(f.name,f.path)
	}
	if c.cfg.SocketOwners {
        c.capture("network/socket-owners.jsonl","/proc/<pid>/fd socket links (current net namespace)",func(w io.Writer)(string,error){
            return collectSocketOwners(c.ctx,"/proc",w,c.cfg.MaxProcesses,100000)
        })
    }else{c.skip("network/socket-owners.jsonl","/proc/<pid>/fd","Skipped","socket ownership opt-in not enabled")}
    if commandPath("ss")!="" {
		c.command("network/sockets.txt","ss","-n","-a","-t","-u","-p")
	} else if commandPath("netstat")!="" {
		c.command("network/sockets.txt","netstat","-antup")
	} else { c.skip("network/sockets.txt","ss/netstat","Unavailable","procfs socket tables acquired separately") }
	if commandPath("ip")!="" {
		c.command("network/addresses.txt","ip","address","show")
		c.command("network/ipv4-routes.txt","ip","route","show")
		c.command("network/ipv6-routes.txt","ip","-6","route","show")
		c.command("network/neighbours.txt","ip","neigh","show")
	} else {
		c.command("network/addresses.txt","ifconfig","-a")
		c.command("network/ipv4-routes.txt","route","-n")
	}
    // Mining campaigns benefit from a CPU sample before slow log collection.
    if c.cfg.IncidentProfile=="cryptomining" {c.collectCPU()}
    c.collectLogs()
    if c.cfg.IncidentProfile!="cryptomining" {c.collectCPU()}
    c.collectIncident()
    c.command("network/firewall-nft.txt","nft","list","ruleset")
	// Do not use commands which may automatically load legacy firewall kernel modules.
	c.command("system/uname.txt","uname","-a")
	c.command("system/who.txt","who")
	c.command("system/recent-logins.txt","last","-n","100")
	c.capture("system/local-accounts.jsonl","/etc/passwd and /etc/group (selected non-password fields)",collectAccounts)
	c.collectPackages()
	c.collectServices()
	c.capture("persistence/system-files.jsonl","system service, cron and loader metadata (bounded)",collectPersistence)
	c.collectAdvanced()
	// Logs and baseline system coverage precede supplemental enterprise inventories.
}

type procRow struct {
	PID int    `json:"pid"`
	PPID string `json:"ppid,omitempty"`
	Name string `json:"name,omitempty"`
	State string `json:"state,omitempty"`
	UID string `json:"uid_fields,omitempty"`
	GID string `json:"gid_fields,omitempty"`
	Threads string `json:"threads,omitempty"`
	NamespacePIDs string `json:"namespace_pids,omitempty"`
	RSS string `json:"vm_rss,omitempty"`
	Exe string `json:"executable,omitempty"`
	ExecutableDeleted bool `json:"executable_deleted,omitempty"`
	StartTicks string `json:"start_ticks_since_boot,omitempty"`
    UserTicks string `json:"user_cpu_ticks,omitempty"`
    SystemTicks string `json:"system_cpu_ticks,omitempty"`
    Cgroup string `json:"cgroup,omitempty"`
    RuntimeHint string `json:"runtime_hint,omitempty"`
    NetNamespace string `json:"net_namespace,omitempty"`
    MountNamespace string `json:"mount_namespace,omitempty"`
    PIDNamespace string `json:"pid_namespace,omitempty"`
    CapEff string `json:"cap_eff,omitempty"`
    NoNewPrivs string `json:"no_new_privs,omitempty"`
    Seccomp string `json:"seccomp,omitempty"`
	CommandLine []string `json:"command_line,omitempty"`
	ReadErrors []string `json:"read_errors,omitempty"`
}

func collectProcesses(ctx context.Context,out io.Writer,includeArgs bool,max int)(string,error){
	proc,err:=os.Open("/proc");if err!=nil{return "",err};defer proc.Close()
	entries,err:=proc.ReadDir(max+1025);if err!=nil && !errors.Is(err,io.EOF){return "",err}
	enumerationLimited:=len(entries)>max+1024
	if enumerationLimited{entries=entries[:max+1024]}
	enc:=json.NewEncoder(out)
	var seen,written,vanished,restricted,exeUnavailable int
	for _,entry:=range entries {
		if ctx!=nil && ctx.Err()!=nil{return "process collection cancelled",errIncomplete}
		pid,err:=strconv.Atoi(entry.Name()); if err!=nil || pid<=0 || !entry.IsDir() { continue }
		seen++
		if seen>max { return fmt.Sprintf("process cap=%d; written=%d vanished=%d restricted=%d",max,written,vanished,restricted),errIncomplete }
		root:=filepath.Join("/proc",entry.Name())
        first,firstErr:=readSmall(filepath.Join(root,"stat"),64*1024)
        identity,identityErr:=cpuStat(first)
        if firstErr!=nil || identityErr!=nil {vanished++;continue}
        status,err:=readSmall(filepath.Join(root,"status"),256*1024)
		if errors.Is(err,fs.ErrNotExist) { vanished++; continue }
		row:=procRow{PID:pid}
		if err!=nil {
			restricted++; row.ReadErrors=append(row.ReadErrors,"status: "+err.Error())
		} else {
			for _,line:=range strings.Split(string(status),"\n") {
				key,val,ok:=strings.Cut(line,":"); if !ok { continue }
				val=strings.TrimSpace(val)
				switch key {
				case "PPid":row.PPID=val
				case "Name":row.Name=val
				case "State":row.State=val
				case "Uid":row.UID=val
				case "Gid":row.GID=val
				case "Threads":row.Threads=val
				case "NSpid":row.NamespacePIDs=val
				case "VmRSS":row.RSS=val
                case "CapEff":row.CapEff=val
                case "NoNewPrivs":row.NoNewPrivs=val
                case "Seccomp":row.Seccomp=val
				}
			}
		}
		if exe,err:=os.Readlink(filepath.Join(root,"exe")); err==nil { row.Exe=exe;row.ExecutableDeleted=strings.HasSuffix(exe," (deleted)") } else { exeUnavailable++ }
        row.StartTicks=strconv.FormatUint(identity.start,10)
        row.UserTicks=strconv.FormatUint(identity.user,10)
        row.SystemTicks=strconv.FormatUint(identity.system,10)
        if cg,err:=readSmall(filepath.Join(root,"cgroup"),16*1024);err==nil{row.Cgroup=strings.TrimSpace(string(cg));row.RuntimeHint=runtimeHint(row.Cgroup)}
        row.NetNamespace,_=os.Readlink(filepath.Join(root,"ns","net"))
        row.MountNamespace,_=os.Readlink(filepath.Join(root,"ns","mnt"))
        row.PIDNamespace,_=os.Readlink(filepath.Join(root,"ns","pid"))
        if includeArgs {
			data,err:=readSmall(filepath.Join(root,"cmdline"),64*1024)
			if err!=nil {
				row.ReadErrors=append(row.ReadErrors,"cmdline: "+err.Error())
				restricted++
			} else if len(data)>0 {
				row.CommandLine=strings.Split(strings.TrimSuffix(string(data),"\x00"),"\x00")
			}
		}
        // A PID may disappear or be recycled during a live snapshot.
        // Never join fields from two different start-tick identities.
        last,lastErr:=readSmall(filepath.Join(root,"stat"),64*1024)
        lastIdentity,lastIdentityErr:=cpuStat(last)
        if lastErr!=nil || lastIdentityErr!=nil || lastIdentity.start!=identity.start {vanished++;continue}
		if err:=enc.Encode(row); err!=nil { return "process output interrupted",err }
		written++
	}
	detail:=fmt.Sprintf("visible PIDs=%d records=%d vanished=%d read errors=%d exe unavailable=%d; current PID namespace; command lines enabled=%v",seen,written,vanished,restricted,exeUnavailable,includeArgs)
	if enumerationLimited {detail=joinDetail(detail,"proc directory enumeration cap reached")}
	if enumerationLimited || restricted>0 || exeUnavailable>0 || vanished>0 { return detail,errIncomplete }
	return detail,nil
}

// Cgroup name hints only: no container daemon, namespace entry, or workload identity claim.
func runtimeHint(cgroup string) string {
    lower:=strings.ToLower(cgroup)
    switch {
    case strings.Contains(lower,"kubepods"): return "kubernetes"
    case strings.Contains(lower,"libpod-"): return "podman"
    case strings.Contains(lower,"docker-") || strings.Contains(lower,"/docker/"): return "docker"
    case strings.Contains(lower,"cri-containerd-"): return "containerd"
    case strings.Contains(lower,"crio-"): return "cri-o"
    case strings.Contains(lower,"/lxc/") || strings.Contains(lower,"lxc.payload."): return "lxc"
    default:return "unknown"
    }
}

func collectAccounts(w io.Writer)(string,error){ return collectAccountFiles(w,"/etc/passwd","/etc/group") }

func collectAccountFiles(w io.Writer,passwd,group string)(string,error){
	enc:=json.NewEncoder(w)
	processed:=0
	var errs []string
	for _,source:=range []struct{path,kind string}{{passwd,"user"},{group,"group"}} {
		data,err:=readSmall(source.path,4*mib)
		if err!=nil { errs=append(errs,err.Error()); continue }
		for _,line:=range strings.Split(string(data),"\n") {
			line=strings.TrimSpace(line); if line=="" || strings.HasPrefix(line,"#") {continue}
			p:=strings.Split(line,":")
			// The password field at index 1 is deliberately never emitted.
			var row map[string]any
			if source.kind=="user" && len(p)==7 {
				row=map[string]any{"kind":"user","name":p[0],"uid":p[2],"gid":p[3],"home":p[5],"shell":p[6]}
			} else if source.kind=="group" && len(p)==4 {
				row=map[string]any{"kind":"group","name":p[0],"gid":p[2],"members":p[3]}
			} else { continue }
			if err:=enc.Encode(row); err!=nil { return fmt.Sprint(processed)+" account records",err }
			processed++
		}
	}
	detail:=fmt.Sprintf("%d local-file records; no NSS/LDAP lookups or password fields",processed)
	if len(errs)>0 { return joinDetail(detail,strings.Join(errs,"; ")),errIncomplete }
	return detail,nil
}

func (c *collector) collectPackages(){
	// Local package databases only. Do not query network repositories.
	found:=false
	for _,p:=range []struct{name,tool string; args []string}{
		{"software/dpkg.tsv","dpkg-query",[]string{"-W","-f=\x24{Package}\t\x24{Version}\t\x24{Architecture}\t\x24{db:Status-Abbrev}\n"}},
		{"software/rpm.tsv","rpm",[]string{"-qa","--qf","%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{INSTALLTIME}\n"}},
		{"software/apk.txt","apk",[]string{"info","-v"}},
		{"software/pacman.txt","pacman",[]string{"-Q"}},
	}{
		if commandPath(p.tool)=="" { continue }
		found=true; c.command(p.name,p.tool,p.args...)
	}
	if !found { c.skip("software/packages.txt","dpkg-query/rpm/apk/pacman","Unavailable","no supported local package-query tool") }
}

func (c *collector) collectServices(){
	if _,err:=os.Stat("/run/systemd/system"); err==nil && commandPath("systemctl")!="" {
		c.command("services/systemd-units.txt","systemctl","list-units","--type=service","--all","--no-pager","--no-legend")
		c.command("services/systemd-unit-files.txt","systemctl","list-unit-files","--type=service","--no-pager","--no-legend")
		c.command("services/systemd-timers.txt","systemctl","list-timers","--all","--no-pager")
	} else { c.skip("services/systemd-units.txt","systemctl","Skipped","systemd runtime not detected in current scope") }
	if commandPath("rc-status")!="" { c.command("services/openrc-status.txt","rc-status","--all") }
	if commandPath("rc-update")!="" { c.command("services/openrc-runlevels.txt","rc-update","show") }
	// Never execute arbitrary SysV init scripts with 'status' or any other argument.
	// Their presence and hashes are assessed by the persistence inventory.
}

func collectPersistence(w io.Writer)(string,error){
	enc:=json.NewEncoder(w)
	roots:=[]string{"/etc/systemd/system","/usr/lib/systemd/system","/lib/systemd/system",
		"/etc/systemd/user","/usr/lib/systemd/user","/lib/systemd/user","/run/systemd/system","/run/systemd/transient",
		"/etc/containers/systemd","/usr/share/containers/systemd","/etc/docker/daemon.json",
        "/etc/systemd/system.control","/run/systemd/system.control","/etc/systemd/network","/etc/kubernetes/manifests","/etc/containers/registries.conf.d","/etc/containerd/config.toml","/etc/crio/crio.conf.d",
		"/etc/init.d","/etc/rc.d/init.d","/etc/rc.local","/etc/rc0.d","/etc/rc1.d","/etc/rc2.d","/etc/rc3.d","/etc/rc4.d","/etc/rc5.d","/etc/rc6.d","/etc/profile.d","/etc/crontab","/etc/anacrontab",
		"/etc/cron.d","/etc/cron.hourly","/etc/cron.daily","/etc/cron.weekly","/etc/cron.monthly",
		"/var/spool/cron","/var/spool/cron/crontabs","/etc/ld.so.preload"}
	const maxEntries=5000
	const maxHashBytes=64*mib
	count:=0; unavailable:=0; failed:=0; hashSkipped:=0; hashed:=int64(0)
	for _,root:=range roots{
		if _,err:=os.Lstat(root);errors.Is(err,fs.ErrNotExist){unavailable++;continue}
		err:=filepath.WalkDir(root,func(path string,d fs.DirEntry,walkErr error)error{
			if walkErr!=nil {failed++; return nil}
			if count>=maxEntries { return errIncomplete }
			rel,err:=filepath.Rel(root,path);if err!=nil{return err}
			if rel!="." && strings.Count(rel,string(filepath.Separator))>=2 && d.IsDir(){return filepath.SkipDir}
			st,err:=d.Info();if err!=nil{failed++;return nil}
			row:=map[string]any{"path":path,"mode":st.Mode().String(),"size":st.Size(),"mtime_utc":st.ModTime().UTC().Format(time.RFC3339Nano)}
			if stat,ok:=st.Sys().(*syscall.Stat_t);ok{row["uid"]=stat.Uid;row["gid"]=stat.Gid}
			switch {
			case st.Mode()&os.ModeSymlink!=0:
				if target,err:=os.Readlink(path);err==nil{row["symlink_target"]=target}else{failed++;row["error"]=err.Error()}
			case st.Mode().IsRegular():
				// Hash only small regular files within a global read budget;
				// never copy configuration, secrets or cron contents.
				if st.Size()>=0 && st.Size()<=mib && hashed+st.Size()<=maxHashBytes {
					data,err:=readSmall(path,mib)
					if err==nil {
						if hashed+int64(len(data))<=maxHashBytes {
							sum:=sha256.Sum256(data);row["sha256"]=hex.EncodeToString(sum[:]);hashed+=int64(len(data))
                            if strings.HasSuffix(path,".service") || strings.HasSuffix(path,".timer") { row["unit_directives"]=unitDirectives(data) }
						}else{hashSkipped++;row["hash_note"]="hash read budget exceeded"}
					}else{failed++;row["hash_error"]=err.Error()}
				}else{hashSkipped++;row["hash_note"]="size or hash budget limit"}
			}
			count++
			return enc.Encode(row)
		})
		if err!=nil {
			return fmt.Sprintf("inventory stopped; entries=%d unavailable roots=%d errors=%d hashes omitted=%d",count,unavailable,failed,hashSkipped),err
		}
	}
	detail:=fmt.Sprintf("entries=%d absent roots=%d read errors=%d hashes omitted=%d hash bytes=%d; shallow inventory; no file contents",count,unavailable,failed,hashSkipped,hashed)
	if failed>0 || hashSkipped>0 {return detail,errIncomplete};return detail,nil
}

func (c *collector) collectLogs(){
    paths:=[]string{"/var/log/auth.log","/var/log/secure","/var/log/audit/audit.log","/var/log/syslog","/var/log/messages",
        "/var/log/kern.log","/var/log/cron","/var/log/daemon.log","/var/log/dpkg.log","/var/log/yum.log","/var/log/dnf.log","/var/log/zypp/history","/var/log/apk.log"}
    tail:=func(path string){
        name:=strings.ReplaceAll(strings.TrimPrefix(path,"/var/log/"),"/","_")
        c.tail(filepath.Join("logs","classic",name+".tail"),path)
    }
    for _,path:=range paths[:3]{tail(path)}
    if c.cfg.SkipLogs {
        c.skip("logs/journal.jsonl","journalctl","Skipped","logs disabled by operator")
        c.skip("logs/kernel.txt","dmesg","Skipped","logs disabled by operator")
    }else{
        args:=[]string{"--no-pager","--utc","-o","json","--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_COMM,_PID,_UID,_HOSTNAME,_SYSTEMD_UNIT",
            fmt.Sprintf("--since=-%dh",c.cfg.LogHours),"-n",strconv.Itoa(c.cfg.JournalLines)}
        c.command("logs/journal.jsonl","journalctl",args...)
        if last:=c.results[len(c.results)-1];last.Status=="Failed" && last.Bytes==0 {
            // Older systemd versions may not support output-field selection.
            c.command("logs/journal.txt","journalctl","--no-pager","--utc","-o","short-iso",
                fmt.Sprintf("--since=-%dh",c.cfg.LogHours),"-n",strconv.Itoa(c.cfg.JournalLines))
        }
        c.command("logs/kernel.txt","dmesg")
    }
    for _,path:=range paths[3:]{tail(path)}
    // Rotated logs are exact raw bytes (gzip stays compressed). No arbitrary globbing.
    if c.cfg.SkipLogs || c.cfg.Profile=="quick" {
        c.skip("logs/rotated/coverage","known classic log rotations","Skipped","disabled or Quick profile")
        return
    }
    rotationLimit:=2
    if c.cfg.Profile=="deep"{rotationLimit=7}
    for _,path:=range paths{c.collectRotated(path,rotationLimit)}
}

// Scanner is used by tests to validate bounded JSONL evidence records without
// loading an entire acquisition into memory.
func scanJSONLines(r io.Reader,fn func([]byte)error)error{
	s:=bufio.NewScanner(r);s.Buffer(make([]byte,4096),512*1024)
	for s.Scan(){if err:=fn(s.Bytes());err!=nil{return err}}
	return s.Err()
}
