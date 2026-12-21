package main

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const manifestName="manifest.sha256.csv"

type manifestRow struct{ Path string; Bytes int64; SHA256 string }

func hashFile(path,relative string)(manifestRow,error){
	f,err:=openRegular(path); if err!=nil {return manifestRow{},err}; defer f.Close()
	before,err:=f.Stat();if err!=nil{return manifestRow{},err}
	h:=sha256.New()
	n,err:=io.Copy(h,f); if err!=nil{return manifestRow{},err}
	after,err:=f.Stat();if err!=nil{return manifestRow{},err}
	if n!=before.Size() || before.Size()!=after.Size() || !before.ModTime().Equal(after.ModTime()){
		return manifestRow{},fmt.Errorf("file changed while hashing: %s",path)
	}
	return manifestRow{Path:relative,Bytes:n,SHA256:hex.EncodeToString(h.Sum(nil))},nil
}

func scanEvidence(root string)([]manifestRow,error){
	var records []manifestRow
	err:=filepath.WalkDir(root,func(path string,d fs.DirEntry,walkErr error)error{
		if walkErr!=nil{return walkErr}
		if d.IsDir(){return nil}
		rel,err:=filepath.Rel(root,path);if err!=nil{return err}
		rel=filepath.ToSlash(rel)
		if rel==manifestName{return nil}
		if !d.Type().IsRegular(){return fmt.Errorf("unexpected nonregular evidence entry: %s",rel)}
		row,err:=hashFile(path,rel);if err!=nil{return err}
		records=append(records,row);return nil
	})
	sort.Slice(records,func(i,j int)bool{return records[i].Path<records[j].Path})
	return records,err
}

func seal(root string)([]manifestRow,error){
	records,err:=scanEvidence(root);if err!=nil{return nil,err}
	return sealRows(root,records)
}

func sealRows(root string,records []manifestRow)([]manifestRow,error){
	f,err:=createPrivate(filepath.Join(root,manifestName));if err!=nil{return nil,err};defer f.Close()
	w:=csv.NewWriter(f)
	if err:=w.Write([]string{"Path","Bytes","SHA256"});err!=nil{return nil,err}
	for _,row:=range records{
		if err:=w.Write([]string{row.Path,strconv.FormatInt(row.Bytes,10),row.SHA256});err!=nil{return nil,err}
	}
	w.Flush();if err:=w.Error();err!=nil{return nil,err}
	if err:=f.Sync();err!=nil{return nil,err}
	if err:=f.Close();err!=nil{return nil,err}
	// Include the sealed manifest when verifying the archive, but never hash
	// the manifest into itself.
	row,err:=hashFile(filepath.Join(root,manifestName),manifestName)
	if err!=nil{return nil,err}
	return append(records,row),nil
}

func verifyArchive(archive string,expected []manifestRow)error{
	z,err:=zip.OpenReader(archive);if err!=nil{return err};defer z.Close()
	want:=make(map[string]manifestRow,len(expected))
	for _,row:=range expected{
		if _,ok:=want[row.Path];ok{return fmt.Errorf("duplicate expected path: %s",row.Path)}
		want[row.Path]=row
	}
	seen:=make(map[string]bool,len(expected))
	for _,entry:=range z.File{
		row,ok:=want[entry.Name]
		if !ok || seen[entry.Name] || !entry.Mode().IsRegular(){
			return fmt.Errorf("unexpected, duplicate or nonregular archive entry: %s",entry.Name)
		}
		if entry.UncompressedSize64!=uint64(row.Bytes){return fmt.Errorf("archive size mismatch: %s",entry.Name)}
		in,err:=entry.Open();if err!=nil{return err}
		h:=sha256.New()
		n,err:=io.Copy(h,io.LimitReader(in,row.Bytes+1))
		closeErr:=in.Close()
		if err!=nil{return err};if closeErr!=nil{return closeErr}
		if n!=row.Bytes || !strings.EqualFold(hex.EncodeToString(h.Sum(nil)),row.SHA256){
			return fmt.Errorf("archive hash mismatch: %s",entry.Name)
		}
		seen[entry.Name]=true
	}
	if len(seen)!=len(want){return fmt.Errorf("archive missing evidence entries")}
	return nil
}

func buildZip(root,partial string,expected []manifestRow)error{
	f,err:=createPrivate(partial);if err!=nil{return err};defer f.Close()
	zw:=zip.NewWriter(f)
	for _,row:=range expected{
		if !filepath.IsLocal(row.Path) || filepath.ToSlash(filepath.Clean(row.Path))!=row.Path {
			zw.Close();return fmt.Errorf("invalid evidence filename: %s",row.Path)
		}
		in,err:=openRegular(filepath.Join(root,filepath.FromSlash(row.Path)))
		if err!=nil{zw.Close();return err}
		st,err:=in.Stat();if err!=nil{in.Close();zw.Close();return err}
		hdr:=&zip.FileHeader{Name:row.Path,Method:zip.Deflate}
		hdr.SetMode(0600)
		hdr.SetModTime(st.ModTime().UTC())
		out,err:=zw.CreateHeader(hdr);if err!=nil{in.Close();zw.Close();return err}
		h:=sha256.New()
		n,err:=io.Copy(io.MultiWriter(out,h),io.LimitReader(in,row.Bytes+1))
		in.Close()
		if err!=nil{zw.Close();return err}
		if n!=row.Bytes || !strings.EqualFold(hex.EncodeToString(h.Sum(nil)),row.SHA256){
			zw.Close();return fmt.Errorf("evidence changed after sealing: %s",row.Path)
		}
	}
	if err:=zw.Close();err!=nil{return err}
	if err:=f.Sync();err!=nil{return err}
	return f.Close()
}

func createVerifiedArchive(root string,expected []manifestRow)(string,error){
	archive:=root+".zip"; partial:=archive+".partial"; sidecar:=archive+".sha256"
	for _,path:=range []string{archive,partial,sidecar}{
		if _,err:=os.Lstat(path);err==nil{return "",fmt.Errorf("refusing to overwrite: %s",path)} else if !os.IsNotExist(err){return "",err}
	}
	if err:=buildZip(root,partial,expected);err!=nil{return "",err}
	if err:=verifyArchive(partial,expected);err!=nil{return "",err}
	// Recheck directory contents against the seal, including any unexpected
	// additions. The archive has no unchecked source files.
	actual,err:=scanEvidence(root);if err!=nil{return "",err}
	manifest,err:=hashFile(filepath.Join(root,manifestName),manifestName)
	if err!=nil{return "",err};actual=append(actual,manifest)
	if len(actual)!=len(expected){return "",fmt.Errorf("evidence directory changed after sealing")}
	for i,row:=range actual{
		if row!=expected[i]{return "",fmt.Errorf("evidence changed after sealing: %s",row.Path)}
	}
	hash,err:=hashFile(partial,"");if err!=nil{return "",err}
	// A hard link publishes a fully verified file atomically without replacing
	// an existing destination. Unsupported filesystems leave the partial ZIP
	// and source directory intact; use --skip-archive on those destinations.
	if err:=os.Link(partial,archive);err!=nil{return "",fmt.Errorf("publish verified ZIP (hard link required): %w",err)}
	f,err:=createPrivate(sidecar);if err!=nil{return "",err};defer f.Close()
	if _,err:=fmt.Fprintf(f,"%s  %s\n",hash.SHA256,filepath.Base(archive));err!=nil{return "",err}
	if err:=f.Sync();err!=nil{return "",err}
	if err:=f.Close();err!=nil{return "",err}
	if err:=os.Remove(partial);err!=nil{return "",fmt.Errorf("verified ZIP published, could not remove temporary hard link: %w",err)}
	return archive,nil
}
