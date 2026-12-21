// ArtifactHog Linux: local, authorized incident-response triage.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const version = "2.10.0-rc.1"
const mib int64 = 1024 * 1024

type config struct {
	Output, CaseID, Profile, IncidentProfile string
	ArtifactGroups map[string]bool
	IncludeWebLogs, IncludeAppLogs bool
	SkipArchive, SkipLogs, CommandLines, SocketOwners bool
	MaxArtifact, MaxTotal, LogTail int64
	Timeout, MaxDuration time.Duration
	LogHours, JournalLines, MaxProcesses int
}

func parseArgs(args []string, out io.Writer) (config, bool, error) {
	var c config
	f := flag.NewFlagSet("artifacthog-linux", flag.ContinueOnError)
	f.SetOutput(out)
	f.StringVar(&c.Output, "out", ".", "approved evidence destination")
	f.StringVar(&c.CaseID, "case-id", "", "case identifier (metadata only)")
	f.StringVar(&c.Profile,"profile","standard","quick, standard, or deep (sensitive options remain explicit)")
	f.StringVar(&c.IncidentProfile,"incident-profile","general","general, cryptomining, ssh-intrusion, web-compromise, ransomware, container-incident, lateral-movement, data-exfiltration, insider-threat, custom")
    groups:=f.String("artifact-groups","","comma-separated allowlisted groups for custom profile: filesystem,sessions,web,applications")
    f.BoolVar(&c.IncludeAppLogs,"include-app-logs",false,"opt in to bounded allowlisted database/application logs; may contain sensitive queries")
    f.BoolVar(&c.IncludeWebLogs,"include-web-logs",false,"opt in to bounded known web access/error logs; may contain sensitive URLs")
    f.DurationVar(&c.MaxDuration,"max-duration",10*time.Minute,"collection time budget; sealing is excluded")
	f.BoolVar(&c.SkipArchive, "skip-archive", false, "retain sealed directory without ZIP")
	f.BoolVar(&c.SkipArchive, "artifacts-only", false, "alias for --skip-archive: individual artifacts and catalog only")
	f.BoolVar(&c.SkipLogs, "skip-logs", false, "skip journal, classic logs and kernel log")
	f.BoolVar(&c.SocketOwners, "include-socket-owners", false, "opt in to bounded same-namespace socket inode/PID snapshots (no file contents)")
	f.BoolVar(&c.CommandLines, "include-command-lines", false, "opt in to process command lines (may expose sensitive arguments)")
	a := f.Int("max-artifact-mib", 16, "maximum bytes per collector in MiB")
	t := f.Int("max-total-mib", 256, "maximum collected data in MiB (metadata/archive overhead excluded)")
	l := f.Int("log-tail-mib", 4, "maximum tail of each classic log in MiB")
	f.DurationVar(&c.Timeout, "timeout", 15*time.Second, "timeout per external command")
	f.IntVar(&c.LogHours, "log-hours", 48, "journal lookback in hours")
	f.IntVar(&c.JournalLines, "journal-lines", 10000, "maximum journal entries")
	f.IntVar(&c.MaxProcesses, "max-processes", 20000, "maximum process records")
	v := f.Bool("version", false, "print version and exit")
	if err := f.Parse(args); err != nil { return c, false, err }
	if *v { return c, true, nil }
	if f.NArg() != 0 { return c, false, errors.New("unexpected positional argument") }
	c.Profile=strings.ToLower(c.Profile)
    c.IncidentProfile=strings.ToLower(c.IncidentProfile)
    var err error
    c.ArtifactGroups,err=incidentGroups(c.IncidentProfile,*groups)
    if err!=nil{return c,false,err}
    if c.IncludeAppLogs && !c.ArtifactGroups["applications"] {return c,false,errors.New("--include-app-logs requires container-incident or custom applications group")}
    if c.IncludeWebLogs && !c.ArtifactGroups["web"] {return c,false,errors.New("--include-web-logs requires web-compromise or custom web group")}
	explicit:=map[string]bool{}
	f.Visit(func(x *flag.Flag){explicit[x.Name]=true})
	switch c.Profile {
	case "quick":
		if !explicit["max-artifact-mib"] {*a=4}
		if !explicit["max-total-mib"] {*t=64}
		if !explicit["log-tail-mib"] {*l=1}
		if !explicit["timeout"] {c.Timeout=5*time.Second}
		if !explicit["max-duration"] {c.MaxDuration=2*time.Minute}
		if !explicit["log-hours"] {c.LogHours=12}
		if !explicit["journal-lines"] {c.JournalLines=2000}
		if !explicit["max-processes"] {c.MaxProcesses=5000}
	case "standard":
	case "deep":
		if !explicit["max-artifact-mib"] {*a=64}
		if !explicit["max-total-mib"] {*t=1024}
		if !explicit["log-tail-mib"] {*l=16}
		if !explicit["timeout"] {c.Timeout=30*time.Second}
		if !explicit["max-duration"] {c.MaxDuration=30*time.Minute}
		if !explicit["log-hours"] {c.LogHours=168}
		if !explicit["journal-lines"] {c.JournalLines=50000}
		if !explicit["max-processes"] {c.MaxProcesses=50000}
	default: return c,false,errors.New("invalid profile; use quick, standard or deep")
	}
	if c.MaxDuration < time.Second || c.MaxDuration > 24*time.Hour {return c,false,errors.New("invalid collection time budget")}
	if c.Output == "" || len(c.CaseID) > 256 || *a < 1 || *a > 1024 ||
		*t < 1 || *t > 32768 || *l < 1 || *l > 1024 ||
		c.Timeout < time.Second || c.Timeout > 2*time.Minute ||
		c.LogHours < 1 || c.LogHours > 720 || c.JournalLines < 1 ||
		c.JournalLines > 100000 || c.MaxProcesses < 1 || c.MaxProcesses > 100000 {
		return c, false, errors.New("invalid option or limit; run --help")
	}
	c.MaxArtifact, c.MaxTotal, c.LogTail = int64(*a)*mib, int64(*t)*mib, int64(*l)*mib
	if c.LogTail > c.MaxArtifact { c.LogTail = c.MaxArtifact }
	return c, false, nil
}

func utc() string { return time.Now().UTC().Format(time.RFC3339Nano) }
var unsafeHost = regexp.MustCompile("[^A-Za-z0-9._-]")

func newRunDir(parent, host string) (string, error) {
	absolute, err := filepath.Abs(parent)
	if err != nil { return "", err }
	if err := os.MkdirAll(absolute, 0700); err != nil { return "", err }
	host = unsafeHost.ReplaceAllString(host, "_")
	if len(host) > 64 { host = host[:64] }
	if host == "" { host = "unknown" }
	return os.MkdirTemp(absolute, "DFIR-"+host+"-"+time.Now().UTC().Format("20060102T150405.000Z")+"-")
}

func createPrivate(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
}

func writeJSON(path string, data any) error {
	f, err := createPrivate(path)
	if err != nil { return err }
	e := json.NewEncoder(f)
	e.SetIndent("", "  ")
	if err := e.Encode(data); err != nil { f.Close(); return err }
	if err := f.Sync(); err != nil { f.Close(); return err }
	return f.Close()
}

func main() {
	// In addition to explicit permissions, never inherit a permissive umask.
	syscall.Umask(0077)
	cfg, showVersion, err := parseArgs(os.Args[1:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) { return }
	if err != nil { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
	if showVersion { fmt.Printf("ArtifactHog Linux %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH); return }
	ctx, stop := signal.NotifyContext(context.Background(),os.Interrupt,syscall.SIGTERM)
	defer stop()
	code, err := run(ctx,cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ArtifactHog:", err)
		fmt.Fprintln(os.Stderr, "Any evidence directory and partial archive have been retained.")
		os.Exit(1)
	}
	os.Exit(code)
}

func run(parent context.Context,cfg config) (int, error) {
	host, _ := os.Hostname()
	root, err := newRunDir(cfg.Output, host)
	if err != nil { return 1, err }
	fmt.Println("Evidence directory:", root)
	start := utc()
	log, err := createPrivate(filepath.Join(root, "ArtifactHog.log"))
	if err != nil { return 1, err }
	defer log.Close()
	ctx, cancel:=context.WithTimeout(parent,cfg.MaxDuration)
	defer cancel()
	c := collector{root: root, cfg: cfg, log: log, ctx:ctx}
	c.note("Started local live acquisition; euid="+fmt.Sprint(os.Geteuid()))
	var disk syscall.Statfs_t
	if syscall.Statfs(root,&disk)==nil {
		free:=uint64(disk.Bavail)*uint64(disk.Bsize)
		needed:=uint64(cfg.MaxTotal); if !cfg.SkipArchive { needed*=2 }
		c.note(fmt.Sprintf("Destination free bytes=%d; configured maximum with archive allowance=%d (metadata overhead excluded)",free,needed))
		if free<needed { fmt.Fprintln(os.Stderr,"Warning: free space is below the configured maximum; acquisition may be incomplete.") }
	}
	collectAll(&c)
	if ctx.Err()!=nil {c.skip("acquisition-control","operator signal or deadline","Partial",ctx.Err().Error())}
	if c.logErr != nil { return 1, fmt.Errorf("acquisition log: %w", c.logErr) }
	if err := writeStatuses(root, c.results); err != nil { return 1, err }
	counts := make(map[string]int)
	for _, result := range c.results { counts[result.Status]++ }
    gaps:=[]map[string]string{}
    for _,r:=range c.results {
        if r.Status!="Collected" {gaps=append(gaps,map[string]string{"artifact":r.Artifact,"status":r.Status})}
    }
    if err:=writeJSON(filepath.Join(root,"collection-summary.json"),map[string]any{
        "schema":"artifacthog.collection_summary/1","platform":"Linux","outcomes":counts,
        "review_required":gaps,"notice":"Live acquisition outcomes only; missing, skipped or empty sources do not establish absence of activity.",
        "status_file":"acquisition-status.csv","catalog":"artifact-catalog.json",
    });err!=nil{return 1,err}
	partial := counts["Failed"] > 0 || counts["Partial"] > 0
	status := "CompletedWithRecordedOutcomes"
	if partial { status = "Partial" }
	exe, exeErr := os.Executable()
	var binaryHash, binaryHashError string
	if exeErr == nil {
		row, e := hashFile(exe, "")
		if e == nil { binaryHash = row.SHA256 } else { binaryHashError = e.Error() }
	} else { binaryHashError = exeErr.Error() }

	var kernel syscall.Utsname
	kernelRelease := ""
	if syscall.Uname(&kernel) == nil {
		for _, x := range kernel.Release {
			if x == 0 { break }
			kernelRelease += string(byte(x))
		}
	}
	zone, offset := time.Now().Zone()
	meta := map[string]any{
		"Version": version, "EvidenceSchemaVersion": "1.0.0", "Platform": "Linux", "CaseId": cfg.CaseID,
		"ComputerName": host, "AcquisitionUID": os.Getuid(), "EffectiveUID": os.Geteuid(),
		"Elevated": os.Geteuid()==0, "Architecture": runtime.GOARCH,
		"KernelRelease": kernelRelease, "Distribution": distroInfo(),
		"TimeZone": zone, "UTCOffsetSeconds": offset, "StartedUtc": start,
		"CollectionEndedUtc": utc(), "BinarySHA256": binaryHash, "BinaryHashError": binaryHashError,
		"Status": status, "Outcomes": counts, "Profile":cfg.Profile, "IncidentProfile":cfg.IncidentProfile, "ArtifactGroups":cfg.ArtifactGroups, "CollectionCancelled":ctx.Err()!=nil, "ObservedScope": namespaceInfo(),
		"Limits": map[string]any{"MaxArtifactBytes": cfg.MaxArtifact, "MaxTotalBytes": cfg.MaxTotal,
			"LogTailBytes": cfg.LogTail, "CollectionDuration":cfg.MaxDuration.String(), "CommandTimeout": cfg.Timeout.String(), "LogHours": cfg.LogHours,
			"JournalLines": cfg.JournalLines, "MaxProcesses": cfg.MaxProcesses},
		"Options": map[string]bool{"SkipLogs":cfg.SkipLogs, "SkipArchive":cfg.SkipArchive,
			"IncludeCommandLines":cfg.CommandLines,"IncludeSocketOwners":cfg.SocketOwners,"IncludeWebLogs":cfg.IncludeWebLogs,"IncludeAppLogs":cfg.IncludeAppLogs},
		"ScopeNote": "Live acquisition in the current PID, mount, user and network namespaces; no host-namespace entry.",
	}
	if err := writeJSON(filepath.Join(root,"acquisition.json"), meta); err != nil { return 1, err }
	c.note(fmt.Sprintf("Collection ended; failed=%d partial=%d; sealing evidence", counts["Failed"], counts["Partial"]))
	if c.logErr != nil { return 1, c.logErr }
	if err := log.Sync(); err != nil { return 1, err }
	if err := log.Close(); err != nil { return 1, err }
	// No file within root is changed after manifest creation.
	manifest, err := sealWithCatalog(root,c.results)
	if err != nil { return 1, err }
	if !cfg.SkipArchive {
		archive, err := createVerifiedArchive(root, manifest)
		if err != nil { return 1, err }
		fmt.Println("Verified archive:", archive)
		fmt.Println("Archive SHA-256:", archive+".sha256")
	}
	fmt.Println("Individual artifact catalog:", filepath.Join(root,"artifact-catalog.json"))
	fmt.Println("Evidence directory retained:", root)
	if partial { fmt.Println("Review acquisition-status.csv for failed or partial collectors."); return 2, nil }
	return 0, nil
}

func distroInfo() map[string]string {
	info := make(map[string]string)
	for _, path := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		data, err := readSmall(path, 256*1024)
		if err != nil { continue }
		for _, line := range strings.Split(string(data), "\n") {
			key, value, ok := strings.Cut(line, "=")
			if !ok { continue }
			switch key {
			case "ID", "ID_LIKE", "NAME", "VERSION_ID", "PRETTY_NAME":
				info[key] = strings.Trim(value, "\"'")
			}
		}
		if len(info)>0 { info["Source"]=path; return info }
	}
	for _, path := range []string{"/etc/redhat-release","/etc/SuSE-release","/etc/alpine-release","/etc/debian_version"} {
		if data, err := readSmall(path, 4096); err == nil {
			info["PRETTY_NAME"] = strings.TrimSpace(string(data)); info["Source"] = path; break
		}
	}
	return info
}

func namespaceInfo() map[string]any {
	scope := make(map[string]any)
	for _, n := range []string{"mnt","pid","net","user","uts","cgroup"} {
		if target, err := os.Readlink("/proc/self/ns/"+n); err == nil { scope[n]=target }
	}
	if data, err := readSmall("/proc/1/comm", 4096); err == nil { scope["PID1Comm"]=strings.TrimSpace(string(data)) }
	var markers []string
	for _, path := range []string{"/.dockerenv","/run/.containerenv"} {
		if _,err := os.Lstat(path); err==nil { markers=append(markers,path) }
	}
	scope["ContainerMarkers"]=markers
	return scope
}
