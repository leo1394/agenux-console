package consumerauth

import (
    "encoding/json"
    "errors"
    "log"
    "maps"
    "os"
    "path/filepath"
    "slices"
    "strings"
    "sync"
)

type ApplicationTarget struct {
    Tenant string `json:"tenant"`
    Audience string `json:"audience"`
}

type registration struct {
    Tags *tagPolicy `json:"service_tags,omitempty"`
    Target *ApplicationTarget `json:"target,omitempty"`
    Name string `json:"name,omitempty"`
    DisabledTools []string `json:"mcp_disabled_tools,omitempty"`
    StaticBinding string `json:"static_mcp_binding,omitempty"`
    MCPScopes []string `json:"mcp_scopes,omitempty"`
    MCPPermissions map[string][]string `json:"mcp_permissions,omitempty"`
    Revision string `json:"revision"`
    Suspended bool `json:"suspended"`
}

type registry struct {
    sync.RWMutex
    records map[string]registration
}

var ErrApplication=errors.New("invalid application or target")
var ErrNameTaken=errors.New("application name already registered")

func(s *Server)Targets()[]ApplicationTarget{return slices.Clone(s.cfg.ApplicationTargets)}

func(s *Server)loadRegistry()error{
    for _,t:=range s.cfg.ApplicationTargets{
        if strings.TrimSpace(t.Tenant)==""||t.Audience==""||len(s.cfg.ResourceSecrets[t.Audience])<32{return ErrApplication}
    }
    dir:=filepath.Join(s.cfg.StateDir,"applications")
    if err:=os.Mkdir(dir,0700);err==nil{
        return s.saveRegistry(map[string]registration{})
    }else if !os.IsExist(err){return err}
    st,err:=os.Lstat(dir)
    if err!=nil||!st.IsDir()||st.Mode().Perm()&0077!=0{return ErrApplication}
    file:=filepath.Join(dir,"registry.json")
    st,err=os.Lstat(file)
    if err!=nil||!st.Mode().IsRegular()||st.Mode().Perm()&0077!=0{return ErrApplication}
    data,err:=os.ReadFile(file)
    if err!=nil{return err}
    var entries map[string]registration
    if json.Unmarshal(data,&entries)!=nil||entries==nil{return ErrApplication}
    for id,r:=range entries{
        tagsOnly:=r.Tags!=nil&&r.Target==nil&&r.StaticBinding==""&&!r.Suspended&&r.Revision==""
        if !validClient(id,"id")||!tagsOnly&&!validClient(r.Revision,"revision"){return ErrApplication}
        if r.Tags!=nil{
            c,ok:=s.cfg.Clients[id]
            if t:=r.Target;t!=nil{
                c=Client{ClientName:r.Name,Tenant:t.Tenant,Audience:t.Audience,App:"console-"+id}
                ok=true
            }
            if !r.Tags.valid()||ok&&r.Tags.Binding!=c.staticBinding(id){return ErrApplication}
        }
        if !validManagedMCP(r.MCPScopes,r.MCPPermissions)||!validDisabled(r.MCPScopes,r.DisabledTools){return ErrApplication}
        if r.Target==nil{
            if r.Name!=""{return ErrApplication}
            if r.StaticBinding==""{
                if len(r.MCPScopes)!=0||len(r.MCPPermissions)!=0{return ErrApplication}
            }else{
                if !validClient(r.StaticBinding,"binding"){return ErrApplication}
                if c,ok:=s.cfg.Clients[id];ok&&r.StaticBinding!=c.staticBinding(id){return ErrApplication}
            }
            continue
        }
        if r.StaticBinding!=""{return ErrApplication}
        if _,ok:=s.cfg.Clients[id];ok||!validClient(id,r.Name)||r.Target.Tenant==""||r.Target.Audience==""{return ErrApplication}
        for _,c:=range s.cfg.Clients{
            if c.Tenant==r.Target.Tenant&&c.App=="console-"+id{return ErrApplication}
        }
    }
    s.apps.records=entries
    return nil
}

// Single issuer writer. Publish a new snapshot only after the atomic rename.
// A missing snapshot in an initialized directory must never revive old grants.
func(s *Server)saveRegistry(next map[string]registration)error{
    data,err:=json.Marshal(next)
    if err!=nil{return err}
    dir:=filepath.Join(s.cfg.StateDir,"applications")
    d,err:=os.Open(dir)
    if err!=nil{return err}
    defer d.Close()
    f,err:=os.CreateTemp(dir,".registry-")
    if err!=nil{return err}
    defer os.Remove(f.Name())
    if _,err=f.Write(data);err==nil{err=f.Sync()}
    if e:=f.Close();err==nil{err=e}
    if err!=nil{return err}
    change,err:=beginChange(s.cfg.StateDir)
    if err!=nil{return err}
    defer change.Close()
    if err=os.Rename(f.Name(),filepath.Join(dir,"registry.json"));err!=nil{return err}
    s.apps.records=next
    return d.Sync()
}

func(c Client)staticBinding(id string)string{
    return digest(id,c.ClientName,c.Tenant,c.App,c.Audience)
}

// Unedited static clients have no grant revision. Use a separate edit token
// so the first save also checks the exact registration and policy reviewed.
func(c Client)editRevision(id string)string{
    if c.managed{return c.revision}
    policy,_:=json.Marshal(c.MCPPermissions)
    return digest(c.staticBinding(id),c.revision,strings.Join(c.MCPScopes," "),string(policy))
}

// Call with the registry locked. MCP and service policies are independent.
func(s *Server)application(id string)(Client,bool){
    r:=s.apps.records[id]
    c,ok:=s.cfg.Clients[id]
    if t:=r.Target;t!=nil{
        if !slices.Contains(s.cfg.ApplicationTargets,*t){return Client{},false}
        c=Client{ClientName:r.Name,Tenant:t.Tenant,Audience:t.Audience,App:"console-"+id,Anonymous:true,managed:true,MCPScopes:r.MCPScopes,MCPPermissions:r.MCPPermissions}
        ok=true
    }else if ok&&r.StaticBinding!=""{
        if r.StaticBinding!=c.staticBinding(id){return Client{},false}
        c.MCPScopes=r.MCPScopes
        c.MCPPermissions=r.MCPPermissions
    }
    if p:=r.Tags;p!=nil{
        if !ok||p.Binding!=c.staticBinding(id){return Client{},false}
        c.tags=p.Names
        c.agentVersions=p.Versions
        c.tagEdit=p.Revision
    }
    c.disabledTools=r.DisabledTools
    c.revision=r.Revision
    return c,ok
}

func(s *Server)CreateApplication(name string,target ApplicationTarget)(string,error){
    if !clientName.MatchString(name)||!slices.Contains(s.cfg.ApplicationTargets,target){return "",ErrApplication}
    s.apps.Lock()
    defer s.apps.Unlock()
    id,err:=NewCredential()
    if err!=nil{return "",err}
    if _,ok:=s.apps.records[id];ok{return "",ErrApplication}
    for key,c:=range s.cfg.Clients{
        if key==id||c.App=="console-"+id{return "",ErrApplication}
        if c.ClientName==name{return "",ErrNameTaken}
    }
    for _,r:=range s.apps.records{if r.Name==name{return "",ErrNameTaken}}
    revision,err:=NewCredential()
    if err!=nil{return "",err}
    next:=maps.Clone(s.apps.records)
    next[id]=registration{Target:&target,Name:name,Revision:revision}
    if err=s.saveRegistry(next);err!=nil{return "",err}
    log.Printf("event=application-created client_id=%s",id)
    return id,nil
}

func(s *Server)SetApplicationActive(id string,active bool)error{
    s.apps.Lock()
    defer s.apps.Unlock()
    if _,ok:=s.application(id);!ok{return ErrApplication}
    r:=s.apps.records[id]
    if r.Suspended!=active{return nil}
    revision,err:=NewCredential()
    if err!=nil{return err}
    r.Suspended=!active
    r.Revision=revision
    next:=maps.Clone(s.apps.records)
    next[id]=r
    if err=s.saveRegistry(next);err!=nil{return err}
    log.Printf("event=application-status client_id=%s active=%t",id,active)
    return nil
}

func clonePermissions(permissions map[string][]string)map[string][]string{
    copy:=maps.Clone(permissions)
    for server,names:=range copy{copy[server]=slices.Clone(names)}
    return copy
}

func validManagedMCP(scopes []string,permissions map[string][]string)bool{
    c:=Client{MCPScopes:scopes,MCPPermissions:permissions}
    if !c.validMCP(){return false}
    for _,names:=range permissions{
        for i,name:=range names{
            if slices.Index(names,name)!=i{return false}
            // The resource server reserves these names for its built-in tools.
            if builtinScope(name)!=""{return false}
        }
    }
    return true
}

// Replace the entire policy against the version reviewed by the operator.
// Rotate the same revision used by challenges, access and refresh grants.
func(s *Server)SetApplicationMCP(id,revision string,scopes []string,permissions map[string][]string)error{
    return s.SetApplicationMCPPolicy(id,revision,scopes,permissions,nil)
}

func(s *Server)SetApplicationMCPPolicy(id,revision string,scopes []string,permissions map[string][]string,disabled []string)error{
    if scopes==nil||permissions==nil||!validManagedMCP(scopes,permissions)||!validDisabled(scopes,disabled){return ErrApplication}
    s.apps.Lock()
    defer s.apps.Unlock()
    c,ok:=s.application(id)
    if !ok||c.editRevision(id)!=revision{return ErrApplication}
    // An old dashboard must not silently remove per-tool restrictions.
    if disabled==nil&&len(c.disabledTools)>0{return ErrApplication}
    if slices.Equal(c.disabledTools,disabled)&&slices.Equal(c.MCPScopes,scopes)&&maps.EqualFunc(c.MCPPermissions,permissions,slices.Equal[[]string]){return nil}
    r:=s.apps.records[id]
    nextRevision,err:=NewCredential()
    if err!=nil{return err}
    if !c.managed{r.StaticBinding=c.staticBinding(id)}
    r.Revision=nextRevision
    r.DisabledTools=slices.Clone(disabled)
    r.MCPScopes=slices.Clone(scopes)
    r.MCPPermissions=clonePermissions(permissions)
    next:=maps.Clone(s.apps.records)
    next[id]=r
    if err=s.saveRegistry(next);err!=nil{return err}
    log.Printf("event=application-mcp client_id=%s scopes=%d extensions=%d",id,len(scopes),len(permissions))
    return nil
}
