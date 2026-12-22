package consumerauth

import (
    "context"
    "encoding/json"
    "errors"
    "net/netip"
    "net/url"
    "slices"
    "sort"
    "strconv"
    "strings"
    "time"
    "unicode"

    "github.com/redis/go-redis/v9"
)

// Only public client metadata may cross the operator export boundary.
// This profile is for a single HTTPS origin behind the gateway.
type ApplicationProfile struct {
    URL string `json:"ai_service_url"`
    Client string `json:"client_id"`
    ClientName string `json:"client_name"`
    Audience string `json:"audience"`
    Scope string `json:"scope"`
    Anonymous bool `json:"anonymous"`
    Redirect string `json:"redirect_uri,omitempty"`
    Suspended bool `json:"suspended,omitempty"`
    DisabledTools []string `json:"mcp_disabled_tools,omitempty"`
    Static bool `json:"static,omitempty"`
    Revision string `json:"managed_revision,omitempty"`
    MCP map[string][]string `json:"mcp_permissions,omitempty"`
    PKCE string `json:"code_challenge_method,omitempty"`
}

func(p *ApplicationProfile)UnmarshalJSON(data []byte)error{
    type profile ApplicationProfile
    var input profile
    if err:=json.Unmarshal(data,&input);err!=nil{return err}
    if !validClient(input.Client,input.ClientName){return errors.New("invalid client_id or client_name")}
    if err:=validateOrigin(input.URL);err!=nil{return err}
    *p=ApplicationProfile(input)
    return nil
}

func ValidOrigin(origin string)bool{
    return validateOrigin(origin)==nil&&strings.IndexFunc(strings.TrimPrefix(origin,"https://"),func(r rune)bool{
        return !(r>='a'&&r<='z'||r>='0'&&r<='9'||strings.ContainsRune(".-:[]",r))
    })<0
}

func validateOrigin(origin string)error{
    u,err:=url.Parse(origin)
    if err!=nil||u.Scheme!="https"||u.Hostname()==""||origin!="https://"+u.Host||u.Host!=strings.ToLower(u.Host)||strings.HasSuffix(u.Hostname(),".")||strings.HasSuffix(u.Host,":")||strings.ContainsAny(origin,"%\\"){return errors.New("expected a single HTTPS gateway origin")}
    host:=u.Hostname()
    if strings.HasPrefix(u.Host,"["){
        if ip,e:=netip.ParseAddr(host);e!=nil||!ip.Is6(){return errors.New("invalid gateway IPv6 address")}
    }else if strings.ContainsAny(host,":[]")||strings.HasPrefix(host,".")||strings.Contains(host,"..")||strings.IndexFunc(host,func(r rune)bool{return unicode.IsSpace(r)||unicode.IsControl(r)})>=0{return errors.New("invalid gateway host")}
    if u.Port()!=""{port,e:=strconv.Atoi(u.Port());if e!=nil||port<1||port>65535{return errors.New("invalid gateway port")}}
    return nil
}

func(s *Server)Applications()([]ApplicationProfile,error){
    origin:=s.cfg.serviceURL()
    if err:=validateOrigin(origin);err!=nil{return nil,err}
    s.apps.RLock()
    defer s.apps.RUnlock()
    ids:=make(map[string]bool,len(s.cfg.Clients)+len(s.apps.records))
    for id:=range s.cfg.Clients{ids[id]=true}
    for id:=range s.apps.records{ids[id]=true}
    profiles:=make([]ApplicationProfile,0,len(ids))
    for id:=range ids{
        c,ok:=s.application(id)
        if !ok{continue}
        if !validClient(id,c.ClientName){return nil,errors.New("invalid application registration")}
        p:=ApplicationProfile{URL:origin,Client:id,ClientName:c.ClientName,Audience:c.Audience,Scope:scopes,Anonymous:c.Anonymous,Suspended:s.apps.records[id].Suspended}
        p.DisabledTools=slices.Clone(c.disabledTools)
        p.Static=!c.managed
        p.Revision=c.editRevision(id)
        if len(c.MCPScopes)>0||len(c.MCPPermissions)>0{
            p.Scope+=" mcp:discover mcp:invoke"
            for _,scope:=range c.MCPScopes{p.Scope+=" "+scope}
            p.MCP=clonePermissions(c.MCPPermissions)
        }
        for _,scope:=range c.attachmentScopes(){p.Scope+=" "+scope}
        if s.login!=nil&&c.Redirect!=""&&len(c.AllowedSubjects)>0{p.Redirect=c.Redirect;p.PKCE="S256"}
        profiles=append(profiles,p)
    }
    sort.Slice(profiles,func(i,j int)bool{if profiles[i].ClientName==profiles[j].ClientName{return profiles[i].Client<profiles[j].Client};return profiles[i].ClientName<profiles[j].ClientName})
    return profiles,nil
}

func(s *Server)permitsGrant(g Grant)bool{
    c,ok:=s.registered(g.Client,g.ClientName)
    return ok&&g.Revision==c.revision&&c.permits(g.Scope)&&c.permitsTools(g)&&(!g.Anonymous||c.Anonymous)&&g.Issuer==s.cfg.Origin&&g.Audience==c.Audience&&g.Tenant==c.Tenant&&g.App==c.App
}

func blockTarget(g Grant,kind string)string{
    switch kind{
    case "grant":return g.ID
    case "device":return g.Confirmation["jkt"]
    case "subject":return g.Subject
    }
    return ""
}

type GrantSummary struct {
    ID,Client,ClientName,App,Tenant,Audience,Subject,Device,Scope,Status string
    Authorized,Expires int64
    Anonymous bool
}

type DeviceCounts struct{
    Active,Total int
}

type GrantStats struct{
    ActiveDevices,HistoryDevices,PartialDevices int
    Active,Total int
    Multiple map[string]DeviceCounts
}

// Keep the original first batch and cursor. Count each grant once across
// the entire SCAN, including devices whose active grants arrive on later pages.
func(s *Server)GrantPage(ctx context.Context,cursor uint64)([]GrantSummary,uint64,*GrantStats,error){
    if cursor!=0{
        rows,next,err:=s.Grants(ctx,cursor)
        return rows,next,nil,err
    }
    ctx,cancel:=context.WithTimeout(ctx,7*time.Second)
    defer cancel()
    return summarizeGrants(ctx,s.Grants)
}

func summarizeGrants(ctx context.Context,scan func(context.Context,uint64)([]GrantSummary,uint64,error))([]GrantSummary,uint64,*GrantStats,error){
    return scanGrantSet(ctx,scan,nil)
}

func scanGrantSet(ctx context.Context,scan func(context.Context,uint64)([]GrantSummary,uint64,error),visit func(string,GrantSummary))([]GrantSummary,uint64,*GrantStats,error){
    stats:=&GrantStats{Multiple:map[string]DeviceCounts{}}
    seen:=map[string]bool{}
    devices:=map[string]DeviceCounts{}
    var first []GrantSummary
    var cursor,more uint64
    for{
        if err:=ctx.Err();err!=nil{return nil,0,nil,err}
        rows,next,err:=scan(ctx,cursor)
        if err!=nil{return nil,0,nil,err}
        if cursor==0{first,more=rows,next}
        for _,g:=range rows{
            if seen[g.ID]{continue}
            seen[g.ID]=true
            key:=g.Device
            if key==""{key="unknown:"+g.ID}
            if visit!=nil{visit(key,g)}
            count:=devices[key]
            count.Total++
            if g.Status=="active"{count.Active++;stats.Active++}
            devices[key]=count
        }
        if next==0{break}
        cursor=next
    }
    stats.Total=len(seen)
    for key,count:=range devices{
        if count.Active==0{stats.HistoryDevices++}else{
            stats.ActiveDevices++
            if count.Active<count.Total{stats.PartialDevices++}
        }
        // A single grant already carries all the counts for its device.
        if count.Total>1{stats.Multiple[key]=count}
    }
    return first,more,stats,nil
}

var ErrMissingGrant=errors.New("no current grant")

func(s *Server)readBinding(key string,data []byte)(Grant,error){
    var g Grant
    if json.Unmarshal(data,&g)!=nil||g.ID==""||g.Issuer!=s.cfg.Origin||s.prefix+"grant:"+g.ID!=key||g.Deadline<=time.Now().Unix(){return Grant{},ErrMissingGrant}
    return g,nil
}

// SCAN is scoped to this issuer and Redis generation. Fetch only public
// binding metadata, never token indexes or the current refresh reference.
func(s *Server)Grants(ctx context.Context,cursor uint64)([]GrantSummary,uint64,error){
    if err:=s.checkGeneration(ctx);err!=nil{return nil,0,err}
    prefix:=s.prefix+"grant:"
    rows:=[]GrantSummary{}
    var keys []string
    for i:=0;i<8;i++{
        var err error
        keys,cursor,err=s.db.Scan(ctx,cursor,prefix+"*",100).Result()
        if err!=nil{return nil,0,err}
        if len(keys)>0||cursor==0{break}
    }
    if len(keys)==0{return rows,cursor,nil}
    pipe:=s.db.Pipeline()
    bindings:=make([]*redis.StringCmd,len(keys))
    ttls:=make([]*redis.DurationCmd,len(keys))
    for i,k:=range keys{
        bindings[i]=pipe.HGet(ctx,k,"binding")
        ttls[i]=pipe.PTTL(ctx,k)
    }
    if _,err:=pipe.Exec(ctx);err!=nil&&!errors.Is(err,redis.Nil){return nil,0,err}
    for i,k:=range keys{
        data,err:=bindings[i].Bytes()
        if errors.Is(err,redis.Nil){continue}
        if err!=nil{return nil,0,err}
        ttl,err:=ttls[i].Result()
        if err!=nil{return nil,0,err}
        if ttl<=0{continue}
        g,err:=s.readBinding(k,data)
        if err!=nil{continue}
        state:=s.blockReason(g)
        if state==""{if s.permitsGrant(g){state="active"}else{state="disabled"}}
        rows=append(rows,GrantSummary{ID:g.ID,Client:g.Client,ClientName:g.ClientName,App:g.App,Tenant:g.Tenant,Audience:g.Audience,Subject:g.Subject,Device:g.Confirmation["jkt"],Scope:g.Scope,Status:state,Authorized:g.Authorized,Expires:min(g.Deadline,time.Now().Add(ttl).Unix()),Anonymous:g.Anonymous})
    }
    if err:=s.checkGeneration(ctx);err!=nil{return nil,0,err}
    return rows,cursor,nil
}

// Operators select a grant, never an arbitrary subject or device from the
// browser. Use the same durable denial as OAuth revocation and the local CLI.
func(s *Server)Restrict(ctx context.Context,id,kind string)error{
    if err:=s.checkGeneration(ctx);err!=nil{return err}
    raw,err:=rawURL.DecodeString(id)
    if err!=nil||len(raw)!=32{return ErrMissingGrant}
    key:=s.prefix+"grant:"+id
    data,err:=s.db.HGet(ctx,key,"binding").Bytes()
    if errors.Is(err,redis.Nil){return ErrMissingGrant}
    if err!=nil{return err}
    g,err:=s.readBinding(key,data)
    if err!=nil{return err}
    target:=blockTarget(g,kind)
    if target==""{return ErrMissingGrant}
    if err=s.checkGeneration(ctx);err!=nil{return err}
    if err=Block(s.cfg.StateDir,kind,target);err!=nil{return err}
    s.audit("admin-block-"+kind,g)
    return nil
}

// Scope pending execution-history queries to the audience of each grant.
// Only a public digest is sent to remote nodes, never the ID itself.
func(s *Server)GrantAudiences(ctx context.Context,ids map[string]string)(map[string][]string,error){
    refs:=map[string][]string{}
    if len(ids)==0{return refs,nil}
    if err:=s.checkGeneration(ctx);err!=nil{return nil,err}
    pipe:=s.db.Pipeline()
    commands:=map[string]*redis.StringCmd{}
    for ref,id:=range ids{
        commands[ref]=pipe.HGet(ctx,s.prefix+"grant:"+id,"binding")
    }
    if _,err:=pipe.Exec(ctx);err!=nil&&!errors.Is(err,redis.Nil){return nil,err}
    for ref,cmd:=range commands{
        raw,err:=cmd.Bytes()
        if errors.Is(err,redis.Nil){continue}
        if err!=nil{return nil,err}
        g,err:=s.readBinding(s.prefix+"grant:"+ids[ref],raw)
        if err==nil{refs[g.Audience]=append(refs[g.Audience],ref)}
    }
    return refs,nil
}
