// ArtifactHog Verify checks sealed offline evidence without extracting it.
package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	version = "2.2.0-rc.4"
	manifest = "manifest.sha256.csv"
	maxManifest int64 = 16 << 20
	maxMetadata int64 = 4 << 20
	maxStatus int64 = 16 << 20
	maxFiles = 100000
	maxPathBytes = 4096
	maxPathDepth = 128
	maxInput int64 = 64 << 30
	maxEvidence int64 = 64 << 30
)

type entry struct {
	size int64
	hash string
}
type source struct {
	files map[string]int64
	open func(string) (io.ReadCloser, error)
}
type report struct {
	VerifierVersion string `json:"verifier_version"`
	Verified bool `json:"verified"`
	InputType string `json:"input_type,omitempty"`
	Schema string `json:"evidence_schema,omitempty"`
	Platform string `json:"platform,omitempty"`
	CollectionStatus string `json:"collection_status,omitempty"`
	Files int `json:"manifest_files"`
	Bytes int64 `json:"manifest_bytes"`
	SHA256 string `json:"input_sha256,omitempty"`
	DigestCompared bool `json:"digest_compared"`
	Error string `json:"error,omitempty"`
	StatusValidated bool `json:"status_validated"`
	outcomes map[string]int64
}

// Canonicalize legacy ZIP separators only; manifest paths always use slashes.
// Never resolve untrusted paths on the host. Check portable ambiguity, including
// drive letters, ADS, empty and dot segments; reject control characters.
func canonical(name string, legacyZIP bool) (string, error) {
	if legacyZIP { name = strings.ReplaceAll(name, "\\", "/") }
	if len(name) > maxPathBytes || strings.Count(name, "/") >= maxPathDepth { return "", errors.New("evidence path exceeds length or depth limit") }
	if name == "." || !fs.ValidPath(name) || !utf8.ValidString(name) || strings.ContainsAny(name, "\\:") {
		return "", fmt.Errorf("unsafe evidence path %q", name)
	}
	for _, part := range strings.Split(name, "/") {
		if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return "", fmt.Errorf("ambiguous evidence path %q", name)
		}
		for _, r := range part {
			if unicode.IsControl(r) { return "", fmt.Errorf("control character in evidence path %q", name) }
		}
	}
	return name, nil
}

type paths struct {
	seen map[string]string
	isFile map[string]bool
	explicit map[string]bool
}
func newPaths() *paths {
	return &paths{map[string]string{},map[string]bool{},map[string]bool{}}
}
// Check full names and ancestors for case aliases and file/directory conflicts.
// An explicit directory may also have been implied by a child entry.
func (p *paths) add(name string, directory bool) error {
	parts := strings.Split(name, "/")
	for i := 1; i <= len(parts); i++ {
		actual := strings.Join(parts[:i], "/")
		fold := strings.ToLower(actual)
		file := i == len(parts) && !directory
		if previous, ok := p.seen[fold]; ok {
			if actual != previous || p.isFile[fold] != file || (i == len(parts) && p.explicit[fold]) {
				return fmt.Errorf("duplicate, ambiguous or conflicting evidence path %q", actual)
			}
		} else {
			if len(p.seen) >= maxFiles*4 { return errors.New("too many path components") }
			p.seen[fold],p.isFile[fold] = actual,file
		}
		if i == len(parts) { p.explicit[fold] = true }
	}
	return nil
}
func validHash(s string) bool {
	if len(s) != 64 { return false }
	_, err := hex.DecodeString(s)
	return err == nil
}
func parseManifest(data []byte) (map[string]entry, int64, error) {
	data = bytes.TrimPrefix(data, []byte{0xef,0xbb,0xbf})
	if !utf8.Valid(data) { return nil,0,errors.New("manifest is not UTF-8") }
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = 3
	header, err := r.Read()
	if err != nil || strings.Join(header,",") != "Path,Bytes,SHA256" { return nil,0,errors.New("invalid manifest header") }
	want := map[string]entry{}
	p := newPaths()
	var total int64
	for {
		row, err := r.Read()
		if err == io.EOF { break }
		if err != nil { return nil,0,fmt.Errorf("invalid manifest CSV: %w",err) }
		if len(want) >= maxFiles { return nil,0,errors.New("too many manifest files") }
		name, err := canonical(row[0],false)
		if err != nil { return nil,0,err }
		if strings.EqualFold(name,manifest) { return nil,0,errors.New("manifest must not reference itself") }
		if err := p.add(name,false); err != nil { return nil,0,err }
		if row[1] == "" || strings.IndexFunc(row[1],func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
			return nil,0,fmt.Errorf("invalid byte length for %q",name)
		}
		n,err := strconv.ParseInt(row[1],10,64)
		if err != nil || n < 0 || n > maxEvidence-total || !validHash(row[2]) {
			return nil,0,fmt.Errorf("invalid size, budget or hash for %q",name)
		}
		total += n
		want[name] = entry{n,strings.ToLower(row[2])}
	}
	for _, name := range []string{"acquisition.json","acquisition-status.csv","ArtifactHog.log"} {
		if _,ok := want[name]; !ok { return nil,0,fmt.Errorf("required evidence file missing from manifest: %q",name) }
	}
	return want,total,nil
}
func readLimited(s source,name string,limit int64) ([]byte,error) {
	size,ok := s.files[name]
	if !ok || size < 0 || size > limit { return nil,fmt.Errorf("missing or oversized file %q",name) }
	f,err := s.open(name); if err != nil { return nil,err }; defer f.Close()
	data,err := io.ReadAll(io.LimitReader(f,limit+1))
	if err != nil { return nil,err }
	if int64(len(data)) != size || int64(len(data)) > limit { return nil,fmt.Errorf("size changed or exceeded for %q",name) }
	return data,nil
}
func hashReader(r io.Reader,size int64) (string,error) {
	h := sha256.New()
	n,err := io.Copy(h,io.LimitReader(r,size+1))
	if err != nil { return "",err }
	if n != size { return "",errors.New("stream size mismatch") }
	return hex.EncodeToString(h.Sum(nil)),nil
}

// Reject duplicate object members (including escape-equivalent keys) and
// excessive metadata nesting before decoding. encoding/json otherwise accepts
// duplicate keys and null into scalar destinations without reporting an error.
func checkJSON(data []byte) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var value func(int) error
	value = func(depth int) error {
		if depth > 64 { return errors.New("metadata nesting exceeds limit") }
		t,err := d.Token()
		if err != nil { return err }
		switch t {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				key,err := d.Token()
				if err != nil { return err }
				name,ok := key.(string)
				if !ok { return errors.New("invalid JSON object key") }
				if seen[name] { return errors.New("duplicate JSON object member") }
				seen[name] = true
				if err := value(depth+1); err != nil { return err }
			}
			end,err := d.Token()
			if err != nil || end != json.Delim('}') { return errors.New("invalid JSON object ending") }
		case json.Delim('['):
			for d.More() { if err := value(depth+1); err != nil { return err } }
			end,err := d.Token()
			if err != nil || end != json.Delim(']') { return errors.New("invalid JSON array ending") }
		case json.Delim('}'), json.Delim(']'):
			return errors.New("unexpected JSON delimiter")
		}
		return nil
	}
	if err := value(0); err != nil { return err }
	if _,err := d.Token(); err != io.EOF { return errors.New("trailing metadata JSON content") }
	return nil
}

func outcomeCount(raw json.RawMessage) (int64,error) {
	var n *int64
	if err := json.Unmarshal(raw,&n); err != nil || n == nil || *n < 0 {
		return 0,errors.New("invalid or missing outcome count")
	}
	return *n,nil
}

// Metadata validation describes the envelope only, not the truth of claims.
// Legacy Windows did not include Platform. No unknown schema is accepted.
func metadata(data []byte,r *report) error {
	data = bytes.TrimPrefix(data,[]byte{0xef,0xbb,0xbf})
	if !utf8.Valid(data) { return errors.New("metadata is not UTF-8") }
	if err := checkJSON(data); err != nil { return fmt.Errorf("invalid metadata JSON: %w",err) }
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data,&m); err != nil || m == nil { return errors.New("invalid acquisition metadata JSON") }
	str := func(key string) (string,error) {
		var v string
		b,ok := m[key]
		if !ok || bytes.Equal(b,[]byte("null")) || json.Unmarshal(b,&v) != nil { return "",fmt.Errorf("missing or invalid metadata %s",key) }
		return v,nil
	}
	var err error
	r.Schema = "legacy-unversioned"
	if _,ok := m["EvidenceSchemaVersion"]; ok {
		r.Schema,err = str("EvidenceSchemaVersion")
		if err != nil || r.Schema != "1.0.0" { return errors.New("unsupported evidence schema version") }
	}
	if _,ok := m["Platform"]; ok { r.Platform,err = str("Platform") } else if r.Schema == "legacy-unversioned" {
		if _,ok := m["PowerShellVersion"]; ok { r.Platform = "Windows" }
	}
	if err != nil || (r.Platform != "Windows" && r.Platform != "Linux") { return errors.New("invalid or unknown acquisition platform") }
	v,err := str("Version"); if err != nil || v == "" { return errors.New("invalid collector version") }
	caseID,err := str("CaseId"); if err != nil { return err }
	if utf8.RuneCountInString(caseID)>256 { return errors.New("CaseId exceeds contract length") }
	if _,err := str("ComputerName"); err != nil { return err }
	var elevated bool
	if b,ok := m["Elevated"]; !ok || bytes.Equal(b,[]byte("null")) || json.Unmarshal(b,&elevated) != nil { return errors.New("invalid Elevated metadata") }
	start,end := time.Time{},time.Time{}
	for i,key := range []string{"StartedUtc","CollectionEndedUtc"} {
		v,err := str(key); if err != nil { return err }
		t,err := time.Parse(time.RFC3339Nano,v)
		if err != nil || !strings.HasSuffix(v,"Z") { return fmt.Errorf("invalid UTC metadata timestamp %s",key) }
		if i == 0 { start=t } else { end=t }
	}
	if end.Before(start) { return errors.New("collection end precedes start") }
	r.CollectionStatus,err = str("Status")
	if err != nil || (r.CollectionStatus != "Partial" && r.CollectionStatus != "CompletedWithRecordedOutcomes") { return errors.New("invalid collection status") }
	// Outcome representation differs by platform; don't infer completeness.
	known := map[string]bool{"Collected":true,"NoData":true,"Skipped":true,"Unavailable":true,"Partial":true,"Failed":true}
	counts := map[string]int64{}
	if r.Platform == "Linux" {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(m["Outcomes"],&raw); err != nil || raw == nil { return errors.New("invalid Linux outcomes") }
		for name,value := range raw {
			n,err := outcomeCount(value)
			if err != nil { return err }
			counts[name] = n
		}
	} else {
		var rows []map[string]json.RawMessage
		if err := json.Unmarshal(m["Outcomes"],&rows); err != nil || rows == nil { return errors.New("invalid Windows outcomes") }
		for _,row := range rows {
			var name *string
			if err := json.Unmarshal(row["Name"],&name); err != nil || name == nil { return errors.New("invalid or missing Windows outcome name") }
			if _,ok := counts[*name]; ok { return errors.New("duplicate Windows outcome") }
			n,err := outcomeCount(row["Count"])
			if err != nil { return err }
			counts[*name] = n
		}
	}
	for k,n := range counts { if !known[k] || n < 0 { return errors.New("invalid outcome name or count") } }
	if (counts["Failed"]>0 || counts["Partial"]>0) != (r.CollectionStatus=="Partial") {
		return errors.New("collection status disagrees with reported outcomes")
	}
	r.outcomes=counts
	return nil
}
// Validate the semantic status envelope in v1 without interpreting Source or
// Detail text. Legacy unversioned envelopes keep their original hash-only status check.
func validateStatus(data []byte,want map[string]entry,r *report)error{
    data=bytes.TrimPrefix(data,[]byte{0xef,0xbb,0xbf})
    if !utf8.Valid(data){return errors.New("status CSV is not UTF-8")}
    c:=csv.NewReader(bytes.NewReader(data));c.FieldsPerRecord=7
    hdr,err:=c.Read()
    if err!=nil||strings.Join(hdr,",")!="Artifact,Source,Status,StartedUtc,EndedUtc,Bytes,Detail" {return errors.New("invalid acquisition status header")}
    counts:=map[string]int64{}
    known:=map[string]bool{"Collected":true,"NoData":true,"Skipped":true,"Unavailable":true,"Partial":true,"Failed":true}
    rows:=0
    seen:=map[string]bool{}
    for {
        row,err:=c.Read()
        if err==io.EOF{break}
        if err!=nil{return errors.New("malformed acquisition status CSV")}
        rows++;if rows>maxFiles{return errors.New("too many acquisition status rows")}
        name,err:=canonical(row[0],false);if err!=nil{return err}
        folded:=strings.ToLower(name);if seen[folded]{return errors.New("duplicate or ambiguous acquisition outcome path")};seen[folded]=true
        state:=row[2];if !known[state]{return errors.New("unknown collection outcome")}
        counts[state]++
        for _,raw:=range row[3:5]{
            if _,err:=time.Parse(time.RFC3339Nano,raw);err!=nil||!strings.HasSuffix(raw,"Z"){return errors.New("invalid acquisition status UTC timestamp")}
        }
        // Byte counts refer to the artifact at collection completion. When
        // final sealed size differs, the envelope cannot describe that artifact reliably.
        file,exists:=want[name]
        if state=="Collected"&&!exists{return errors.New("collected artifact absent from manifest")}
        if row[5]!=""{
            if strings.IndexFunc(row[5],func(r rune)bool{return r<'0'||r>'9'})>=0{return errors.New("invalid acquisition status byte count")}
            n,err:=strconv.ParseInt(row[5],10,64)
            if err!=nil||n<0||(!exists&&n!=0)||(exists&&n!=file.size){return errors.New("status artifact byte count disagrees with manifest")}
        }else if state=="Collected"{return errors.New("collected artifact missing byte count")}
    }
    for state:=range known{if counts[state]!=r.outcomes[state]{return errors.New("acquisition status counts disagree with metadata")}}
    r.StatusValidated=true
    return nil
}

func verify(s source,r *report,expected string) error {
	data,err := readLimited(s,manifest,maxManifest); if err != nil { return err }
	if r.InputType == "directory" {
		h := sha256.Sum256(data); r.SHA256=hex.EncodeToString(h[:])
	}
	if expected != "" {
		r.DigestCompared=true
		if !strings.EqualFold(expected,r.SHA256) { return errors.New("input SHA-256 does not match supplied digest") }
	}
	want,total,err := parseManifest(data); if err != nil { return err }
	r.Files,r.Bytes = len(want),total
	if len(s.files) != len(want)+1 { return errors.New("unexpected or missing files in evidence") }
	for name,row := range want {
		if size,ok := s.files[name]; !ok || size != row.size { return fmt.Errorf("missing file or size mismatch: %q",name) }
		f,err := s.open(name); if err != nil { return err }
		hash,err := hashReader(f,row.size); closeErr := f.Close()
		if err != nil || closeErr != nil || hash != row.hash { return fmt.Errorf("hash/read mismatch: %q",name) }
	}
	// Parse exactly the bytes covered by the manifest (check again because
	// directories may be mutable). V1 status is also checked against metadata.
	meta,err := readLimited(s,"acquisition.json",maxMetadata); if err != nil { return err }
	h:=sha256.Sum256(meta)
	if hex.EncodeToString(h[:]) != want["acquisition.json"].hash { return errors.New("metadata changed during verification") }
	if err:=metadata(meta,r);err!=nil{return err}
    if r.Schema=="1.0.0" {
        status,err:=readLimited(s,"acquisition-status.csv",maxStatus);if err!=nil{return err}
        sum:=sha256.Sum256(status)
        if hex.EncodeToString(sum[:])!=want["acquisition-status.csv"].hash{return errors.New("status changed during verification")}
        if err=validateStatus(status,want,r);err!=nil{return err}
    }
    return nil
}
func collectDirectory(root *os.Root, pathName string) (source,error) {
	s:=source{files:map[string]int64{},open:func(name string)(io.ReadCloser,error) {
		f,err:=root.Open(filepath.FromSlash(name)); if err != nil { return nil,err }
		st,err:=f.Stat(); if err != nil || !st.Mode().IsRegular() {
			f.Close();return nil,fmt.Errorf("not a regular evidence file %q",name)
		}
		return f,nil
	}}
	p:=newPaths()
	err:=filepath.WalkDir(pathName,func(full string,d fs.DirEntry,walkErr error)error{
		if walkErr!=nil { return walkErr }; if full==pathName { return nil }
		rel,err:=filepath.Rel(pathName,full);if err!=nil{return err}
		name,err:=canonical(filepath.ToSlash(rel),false);if err!=nil{return err}
		if err=p.add(name,d.IsDir());err!=nil{return err}
		if d.IsDir(){return nil}
		st,err:=d.Info();if err!=nil{return err}
		if !st.Mode().IsRegular(){return fmt.Errorf("nonregular evidence entry %q",name)}
		if len(s.files)>=maxFiles+1{return errors.New("too many evidence files")}
		s.files[name]=st.Size();return nil
	})
	return s,err
}
func collectZIP(z *zip.Reader) (source,error) {
	s:=source{files:map[string]int64{}}
	entries:=map[string]*zip.File{}
	p:=newPaths()
	if len(z.File)>maxFiles*2 {return s,errors.New("too many ZIP entries")}
	for _,f:=range z.File {
		directory:=strings.HasSuffix(f.Name,"/")||strings.HasSuffix(f.Name,"\\")
		raw:=f.Name
		if directory {raw=raw[:len(raw)-1]}
		name,err:=canonical(raw,true);if err!=nil{return s,err}
		if err=p.add(name,directory);err!=nil{return s,err}
		mode:=f.Mode()
		if directory {
			if mode.Type()!=0 && !mode.IsDir() || f.UncompressedSize64!=0 {return s,fmt.Errorf("invalid ZIP directory %q",name)}
			continue
		}
		if !mode.IsRegular()||f.UncompressedSize64>uint64(maxEvidence){return s,fmt.Errorf("nonregular or oversized ZIP file %q",name)}
		entries[name]=f;s.files[name]=int64(f.UncompressedSize64)
	}
	s.open=func(name string)(io.ReadCloser,error){f,ok:=entries[name];if !ok{return nil,fs.ErrNotExist};return f.Open()}
	return s,nil
}
func inspect(input,expected string,r *report)error{
	st,err:=os.Lstat(input);if err!=nil{return err}
	if st.IsDir(){
		r.InputType="directory"
		root,err:=os.OpenRoot(input);if err!=nil{return err};defer root.Close()
		s,err:=collectDirectory(root,filepath.Clean(input));if err!=nil{return err}
		if err=verify(s,r,expected);err!=nil{return err}
		// Reject additions, removals and changed lengths during verification.
		after,err:=collectDirectory(root,filepath.Clean(input));if err!=nil{return err}
		if len(after.files)!=len(s.files){return errors.New("evidence directory changed during verification")}
		for name,size:=range s.files{if n,ok:=after.files[name];!ok||n!=size{return errors.New("evidence directory changed during verification")}}
		data,err:=readLimited(after,manifest,maxManifest);if err!=nil{return err}
		h:=sha256.Sum256(data);if hex.EncodeToString(h[:])!=r.SHA256{return errors.New("manifest changed during verification")}
		return nil
	}
	if !st.Mode().IsRegular()||st.Size()<0||st.Size()>maxInput{return errors.New("input must be a regular ZIP or evidence directory within size limit")}
	if !strings.EqualFold(filepath.Ext(input),".zip"){return errors.New("only published .zip archives are supported; .partial is not accepted")}
	r.InputType="zip"
	f,err:=os.Open(input);if err!=nil{return err};defer f.Close()
	before,err:=f.Stat();if err!=nil{return err}
	if !before.Mode().IsRegular()||!os.SameFile(st,before)||before.Size()!=st.Size(){return errors.New("input changed before verification")}
	r.SHA256,err=hashReader(f,before.Size());if err!=nil{return err}
	// A user-supplied digest is checked before ZIP parsing.
	if expected!="" {
		r.DigestCompared=true
		if !strings.EqualFold(expected,r.SHA256){return errors.New("input SHA-256 does not match supplied digest")}
	}
	z,err:=zip.NewReader(f,before.Size())
	// Go may report backslash paths as insecure. Our own canonicalizer
	// rejects traversal/ambiguity and handles legacy Windows separators.
	if err!=nil && !errors.Is(err,zip.ErrInsecurePath){return err}
	if z==nil{return errors.New("invalid ZIP")}
	s,err:=collectZIP(z);if err!=nil{return err}
	if err=verify(s,r,expected);err!=nil{return err}
	if _,err=f.Seek(0,io.SeekStart);err!=nil{return err}
	again,err:=hashReader(f,before.Size());if err!=nil||again!=r.SHA256{return errors.New("ZIP changed during verification")}
	return nil
}
func execute(args []string,out,stderr io.Writer)int{
	flags:=flag.NewFlagSet("artifacthog-verify",flag.ContinueOnError);flags.SetOutput(stderr)
	digest:=flags.String("sha256","","expected external SHA-256 (ZIP or directory manifest)")
	jsonOut:=flags.Bool("json",false,"emit JSON result")
	showVersion:=flags.Bool("version",false,"print verifier version")
	flags.Usage=func(){fmt.Fprintln(stderr,"Usage: artifacthog-verify [--sha256 HEX] [--json] PATH");flags.PrintDefaults()}
	if err:=flags.Parse(args);err!=nil{if errors.Is(err,flag.ErrHelp){return 0};return 2}
	if *showVersion{fmt.Fprintln(out,version);return 0}
	if flags.NArg()!=1||(*digest!=""&&!validHash(*digest)){flags.Usage();return 2}
	r:=report{VerifierVersion:version}
	err:=inspect(flags.Arg(0),*digest,&r)
	r.Verified=err==nil
	if err!=nil{r.Error=err.Error()}
	if *jsonOut{if e:=json.NewEncoder(out).Encode(r);e!=nil{return 1}}else if err!=nil{
		fmt.Fprintf(stderr,"Verification failed: %q\n",r.Error)
	}else{
		fmt.Fprintf(out,"Integrity verified: %d files, %d bytes; %s; %s\nSHA-256 (%s): %s\n",r.Files,r.Bytes,r.Schema,r.CollectionStatus,r.InputType,r.SHA256)
		if !r.DigestCompared{fmt.Fprintln(out,"No external digest supplied; internal consistency only.")}
		fmt.Fprintln(out,"Integrity does not establish provenance or acquisition completeness.")
	}
	if err!=nil{return 1};return 0
}
func main(){os.Exit(execute(os.Args[1:],os.Stdout,os.Stderr))}
