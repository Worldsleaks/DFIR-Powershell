package main

import (
 "fmt"
 "path/filepath"
 "strings"
 "sort"
)

const catalogName = "artifact-catalog.json"
const catalogNotice = "Raw forensic evidence may contain personal data, internal identifiers or secrets. Review and minimize each copy before sending it to an approved AI or third party. No automatic transfer or redaction. Hashes describe the original bytes, not redacted copies."

type catalogEntry struct {
 Path string `json:"path"`
 Bytes int64 `json:"bytes"`
 SHA256 string `json:"sha256"`
 Format string `json:"format"`
 Category string `json:"category"`
 Status string `json:"status"`
 ReviewRequired bool `json:"review_required"`
}

func catalogFormat(path string) string {
 switch strings.ToLower(filepath.Ext(path)) {
 case ".json": return "json"
 case ".jsonl": return "jsonl"
 case ".csv": return "csv"
 case ".tsv": return "tsv"
 case ".gz": return "gzip"
 case ".txt", ".tail", ".log": return "text"
 case ".evtx": return "evtx"
 default: return "binary-or-unknown"
 }
}

func sealWithCatalog(root string, outcomes []artifactResult) ([]manifestRow,error) {
 records,err:=scanEvidence(root); if err!=nil{return nil,err}
 states:=map[string]string{}
 for _,o:=range outcomes {states[filepath.ToSlash(o.Artifact)]=o.Status}
 entries:=make([]catalogEntry,0,len(records))
 for _,r:=range records {
  if r.Path==catalogName {return nil,fmt.Errorf("catalog already exists")}
  category,_,found:=strings.Cut(r.Path,"/")
  if !found {category="acquisition"}
  state:=states[r.Path];if state==""{state="Metadata"}
  entries=append(entries,catalogEntry{r.Path,r.Bytes,r.SHA256,catalogFormat(r.Path),category,state,true})
 }
 // The catalog cannot hash itself; the final manifest seals it.
 if err:=writeJSON(filepath.Join(root,catalogName),map[string]any{
  "schema":"artifacthog.artifact_catalog/1","platform":"Linux",
  "notice":catalogNotice,"manifest":"manifest.sha256.csv","status_file":"acquisition-status.csv","artifacts":entries,
 });err!=nil{return nil,err}
 row,err:=hashFile(filepath.Join(root,catalogName),catalogName);if err!=nil{return nil,err}
 records=append(records,row)
 sort.Slice(records,func(i,j int)bool{return records[i].Path<records[j].Path})
 return sealRows(root,records)
}
