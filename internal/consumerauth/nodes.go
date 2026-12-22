package consumerauth

import (
    "crypto/subtle"
    "encoding/json"
    "errors"
    "log"
    "net/http"
    "os"
    "path/filepath"
    "slices"
    "strings"
    "syscall"
    "time"
    "unicode"
    "unicode/utf8"
)

type Node struct{
    ID,Name,Audience string
    Expires,Bound int64
    Refreshed int64 `json:",omitempty"`
    key,next NodeKey
}

type nodeEntry struct{
    Node
    Verifier string
    Origin string
    Generation uint64 `json:",omitempty"`
    NextGeneration uint64 `json:",omitempty"`
    Candidate string `json:",omitempty"`
    Until int64 `json:",omitempty"`
}

type NodeRegistry struct{cfg Config}

func(c Config)Nodes()NodeRegistry{return NodeRegistry{c}}
func(s *Server)Nodes()NodeRegistry{return s.cfg.Nodes()}
func(n NodeRegistry)URL()string{return n.cfg.ConsumerURL}

var ErrNode=errors.New("invalid consumer node")
var ErrInvite=errors.New("invalid or expired code")

func(n NodeRegistry)Audiences()[]string{
    rows:=[]string{}
    for a,key:=range n.cfg.ResourceSecrets{
        if a!=""&&len(key)>=32&&!strings.ContainsAny(a,":\r\n"){rows=append(rows,a)}
    }
    slices.Sort(rows)
    return rows
}

func(n NodeRegistry)read()([]nodeEntry,error){
    if n.URL()==""{return nil,ErrNode}
    path:=filepath.Join(n.cfg.StateDir,"consumers.json")
    st,err:=os.Lstat(path)
    if os.IsNotExist(err){return []nodeEntry{},nil}
    if err!=nil||!st.Mode().IsRegular()||st.Mode().Perm()!=0600||st.Size()>1<<20{return nil,ErrNode}
    data,err:=os.ReadFile(path)
    var rows []nodeEntry
    if err!=nil||json.Unmarshal(data,&rows)!=nil||rows==nil||len(rows)>128{return nil,ErrNode}
    now:=time.Now().Unix()
    for i:=range rows{
        if rows[i].Until<=now{rows[i].Candidate="";rows[i].Until=0}
    }
    return slices.DeleteFunc(rows,func(r nodeEntry)bool{return r.Bound==0&&r.Expires<=now}),nil
}

// The Console and the service owner's local CLI share a directory lock.
// Consumption and activation are one durable rename. Only verifiers persist.
func(n NodeRegistry)change(fn func([]nodeEntry)([]nodeEntry,error))error{
    dir:=n.cfg.StateDir
    st,err:=os.Lstat(dir)
    if err!=nil||!st.IsDir()||st.Mode().Perm()&0077!=0||!ValidOrigin(n.URL()){return ErrNode}
    d,err:=os.Open(dir)
    if err!=nil{return err}
    defer d.Close()
    if err=syscall.Flock(int(d.Fd()),syscall.LOCK_EX);err!=nil{return err}
    rows,err:=n.read()
    if err!=nil{return err}
    next,err:=fn(rows)
    if err!=nil{return err}
    data,err:=json.Marshal(next)
    if err!=nil||len(data)>1<<20{return ErrNode}
    f,err:=os.CreateTemp(dir,".nodes-")
    if err!=nil{return err}
    defer os.Remove(f.Name())
    if _,err=f.Write(data);err==nil{err=f.Sync()}
    if e:=f.Close();err==nil{err=e}
    if err!=nil{return err}
    change,err:=beginChange(dir)
    if err!=nil{return err}
    defer change.Close()
    if err=os.Rename(f.Name(),filepath.Join(dir,"consumers.json"));err!=nil{return err}
    return d.Sync()
}

func(n NodeRegistry)List()([]Node,error){
    rows,err:=n.read()
    if err!=nil{return nil,err}
    nodes:=make([]Node,0,len(rows))
    for _,r:=range rows{
        item:=r.Node
        item.key=r.reportKey(false)
        if r.Candidate!=""{item.next=r.reportKey(true)}
        nodes=append(nodes,item)
    }
    return nodes,nil
}

func(n NodeRegistry)Invite(name,audience string)(Node,string,error){
    var item Node
    name=strings.TrimSpace(name)
    if name==""||!utf8.ValidString(name)||utf8.RuneCountInString(name)>64||strings.IndexFunc(name,unicode.IsControl)>=0||
        !slices.Contains(n.Audiences(),audience){return item,"",ErrNode}
    code,err:=NewCredential()
    if err!=nil{return item,"",err}
    id,err:=NewCredential()
    if err!=nil{return item,"",err}
    item=Node{ID:id,Name:name,Audience:audience,Expires:time.Now().Add(5*time.Minute).Unix()}
    err=n.change(func(rows []nodeEntry)([]nodeEntry,error){
        if len(rows)>=128{return nil,ErrNode}
        for _,r:=range rows{if strings.EqualFold(r.Name,name){return nil,ErrNameTaken}}
        return append(rows,nodeEntry{Node:item,Verifier:digest("invite",code),Origin:n.cfg.Origin}),nil
    })
    if err!=nil{return Node{},"",err}
    log.Printf("event=node-invited node=%s",item.ID)
    return item,code,nil
}

func(n NodeRegistry)Remove(id string)error{
    err:=n.change(func(rows []nodeEntry)([]nodeEntry,error){
        for i,r:=range rows{
            if r.ID==id{return slices.Delete(rows,i,i+1),nil}
        }
        return nil,ErrNode
    })
    if err==nil{log.Printf("event=node-removed node=%s",id)}
    return err
}

type nodeProfile struct{
    ID string `json:"node_id"`
    Origin string `json:"origin"`
    Issuer string `json:"issuer"`
    Audience string `json:"audience"`
    Secret string `json:"secret,omitempty"`
    Tenants []string `json:"console_tenants"`
}

func(n NodeRegistry)Bind(code string)(any,error){
    if !validClient(code,"node"){return nil,ErrInvite}
    verifier:=digest("invite",code)
    secret,err:=NewCredential()
    if err!=nil{return nil,err}
    var profile nodeProfile
    err=n.change(func(rows []nodeEntry)([]nodeEntry,error){
        for i,r:=range rows{
            if r.Bound!=0||r.Expires<=time.Now().Unix()||r.Origin!=n.cfg.Origin||len(n.cfg.ResourceSecrets[r.Audience])<32||
                subtle.ConstantTimeCompare([]byte(r.Verifier),[]byte(verifier))!=1{continue}
            rows[i].Verifier=digest("consumer",secret)
            rows[i].Bound=time.Now().Unix()
            rows[i].Expires=0
            profile=n.profile(r.Node)
            profile.Secret=secret
            return rows,nil
        }
        return nil,ErrInvite
    })
    if err!=nil{return nil,err}
    log.Printf("event=node-bound node=%s",profile.ID)
    return profile,nil
}

func(n NodeRegistry)profile(item Node)nodeProfile{
    p:=nodeProfile{ID:item.ID,Origin:n.cfg.serviceURL(),Issuer:n.cfg.Origin,Audience:item.Audience,Tenants:[]string{}}
    for _,target:=range n.cfg.ApplicationTargets{
        if target.Audience==item.Audience&&!slices.Contains(p.Tenants,target.Tenant){p.Tenants=append(p.Tenants,target.Tenant)}
    }
    return p
}

// The network listener only accepts bound node credentials. In particular it
// cannot be used with the shared credential for the local Unix socket.
func(s *Server)NodeRequest(w http.ResponseWriter,r *http.Request,report func(Node)){
    registry:=s.Nodes()
    rows,err:=registry.read()
    if err!=nil{w.WriteHeader(503);return}
    i,candidate:=registry.authenticate(r,rows)
    if i<0{w.WriteHeader(401);return}
    row:=rows[i]
    if r.URL.Path=="/nodes/v1/report"{
        item:=row.Node
        item.key=row.reportKey(candidate)
        report(item)
        return
    }
    if !strings.HasPrefix(r.URL.Path,"/nodes/v1/"){w.WriteHeader(404);return}
    r.URL.Path=strings.TrimPrefix(r.URL.Path,"/nodes/v1")
    s.resourceDecision(w,r,row.Audience)
}
