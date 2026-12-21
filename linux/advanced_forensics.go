// Additional enterprise metadata in current namespace. Never call container
// sockets, inspect workload secrets, enter namespaces, or copy application configs.
package main

import (
    "io"
    "os"
    "path/filepath"
    "strings"
    "regexp"
    "syscall"
    "errors"
    "fmt"
)

var runtimeDirectories = []struct{ name,path string }{
    {"docker-containers","/var/lib/docker/containers"},
    {"podman-containers","/var/lib/containers/storage/overlay-containers"},
    {"containerd-namespaces","/run/containerd/io.containerd.runtime.v2.task"},
    {"kubelet-pods","/var/lib/kubelet/pods"},
    {"lxc","/var/lib/lxc"},
    {"systemd-generators","/run/systemd/generator"},
    {"systemd-generators-early","/run/systemd/generator.early"},
    {"systemd-generators-late","/run/systemd/generator.late"},
}

// Shallow metadata only. App configuration and container state may contain
// secrets; never copy their contents or call an orchestration API.
var enterpriseMetadata = []struct{ name,path string }{
    {"crio-runtime","/run/containers/storage"},
    {"containerd-state","/run/containerd"},
    {"systemd-units-runtime","/run/systemd/units"},
    {"nginx-config","/etc/nginx"},
    {"apache-config","/etc/apache2"},
    {"httpd-config","/etc/httpd"},
    {"postgresql-config","/etc/postgresql"},
    {"mysql-config","/etc/mysql"},
    {"tomcat-config","/etc/tomcat"},
    {"redis-config","/etc/redis"},
    {"rabbitmq-config","/etc/rabbitmq"},
}

var applicationLogs = []string{
    "/var/log/mysql/error.log","/var/log/mariadb/mariadb.log","/var/log/mysqld.log",
    "/var/log/postgresql/postgresql.log","/var/log/redis/redis-server.log",
    "/var/log/redis/redis.log","/var/log/mongodb/mongod.log",
    "/var/log/rabbitmq/rabbit.log","/var/log/haproxy.log",
}
var pgLog=regexp.MustCompile(`^postgresql-[0-9]{1,2}-[A-Za-z0-9_-]{1,64}\.log$`)

func postgresLogs(root string,limit int)([]string,bool,error){
    fd,err:=syscall.Open(root,syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC,0)
    if err!=nil{return nil,false,err}
    f:=os.NewFile(uintptr(fd),root);defer f.Close()
    entries,err:=f.ReadDir(1025)
    if err!=nil && !errors.Is(err,io.EOF){return nil,false,err}
    limited:=len(entries)>1024
    if limited{entries=entries[:1024]}
    paths:=[]string{}
    for _,e:=range entries{
        if !pgLog.MatchString(e.Name()){continue}
        st,err:=e.Info();if err!=nil{limited=true;continue}
        if !st.Mode().IsRegular(){continue}
        if len(paths)>=limit{limited=true;break}
        paths=append(paths,filepath.Join(root,e.Name()))
    }
    return paths,limited,nil
}

func(c *collector)collectAdvanced(){
    for _,entry:=range append(append([]struct{name,path string}{},runtimeDirectories...),enterpriseMetadata...){
        name:="enterprise/"+entry.name+".jsonl"
        if c.cfg.Profile=="quick"{c.skip(name,entry.path,"Skipped","Quick profile excludes extra directory metadata");continue}
        if _,err:=os.Lstat(entry.path);os.IsNotExist(err){c.skip(name,entry.path,"Unavailable","directory missing");continue}
        c.capture(name,entry.path,func(w io.Writer)(string,error){return collectDirectoryMetadata(c.ctx,entry.path,w,512)})
    }
    if c.cfg.SkipLogs || !c.cfg.IncludeAppLogs || !c.cfg.ArtifactGroups["applications"]{
        c.skip("logs/apps/coverage","fixed application log allowlist","Skipped","explicit application logs opt-in and group required");return
    }
    paths:=append([]string{},applicationLogs...)
    discovered,limited,err:=postgresLogs("/var/log/postgresql",16)
    if err!=nil{c.skip("logs/apps/postgresql-coverage","/var/log/postgresql","Unavailable","versioned log discovery unavailable")}else if limited{
        c.skip("logs/apps/postgresql-coverage","/var/log/postgresql","Partial",fmt.Sprintf("bounded discovery; candidates=%d",len(discovered)))
    }
    paths=append(paths,discovered...)
    for _,source:=range paths{
        name:="logs/apps/"+strings.ReplaceAll(strings.TrimPrefix(source,"/var/log/"),"/","_")+".tail"
        c.tail(name,source)
        if c.cfg.Profile!="quick"{
            cap:=2;if c.cfg.Profile=="deep"{cap=7}
            c.collectRotated(source,cap)
        }
    }
}
