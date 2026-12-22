package consumerauth

import (
    "context"
    "crypto/sha256"
    "encoding/json"
    "errors"
    "log"
    "maps"
    "net"
    "net/http"
    "net/url"
    "os"
    "path/filepath"
    "regexp"
    "slices"
    "strings"
    "time"

    security "agenux-console/internal/consumersecurity"
    "github.com/redis/go-redis/v9"
)

const scopes="session:create session:read chat:send"

type Client struct {
    revision string
    managed bool
    disabledTools []string
    agentVersions map[string]string
    AgentTags string
    tags []string
    tagEdit string
    ClientName string
    Tenant, App, Audience, Redirect string
    Attachments bool
    AttachmentScopes []string
    Anonymous bool
    AllowedSubjects []string
    MCPScopes []string
    MCPPermissions map[string][]string
}

var clientName=regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

func validClient(id,name string)bool{
    if len(id)!=43||!clientName.MatchString(name){return false}
    raw,err:=rawURL.Strict().DecodeString(id)
    return err==nil&&len(raw)==32
}

func(s *Server)registered(id,name string)(Client,bool){
    s.apps.RLock()
    defer s.apps.RUnlock()
    client,ok:=s.application(id)
    return client,ok&&!s.apps.records[id].Suspended&&name!=""&&client.ClientName==name
}

var mcpName=regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

func(c Client)validMCP()bool{
    count:=0
    for i,scope:=range c.MCPScopes{
        if builtinScopes[scope]==nil{return false}
        if slices.Index(c.MCPScopes,scope)!=i{return false}
    }
    for server,names:=range c.MCPPermissions{
        if !mcpName.MatchString(server)||strings.EqualFold(server,"builtin")||len(names)==0{return false}
        for _,n:=range names{
            if !mcpName.MatchString(n){return false}
            switch n{case "app_inspect","app_wait","app_execute","app_snapshot":return false}
            count++
        }
    }
    return count<=48
}

func(c Client)validAttachments()bool{
    if c.Attachments&&c.AttachmentScopes!=nil{return false}
    for i,v:=range c.AttachmentScopes{
        switch v{case "attachment:upload","attachment:read","attachment:delete":default:return false}
        if slices.Index(c.AttachmentScopes,v)!=i{return false}
    }
    return !slices.Contains(c.AttachmentScopes,"attachment:upload")||slices.Contains(c.AttachmentScopes,"attachment:read")
}

func(c Client)attachmentScopes()[]string{
    if c.Attachments&&c.AttachmentScopes==nil{return []string{"attachment:upload","attachment:read","attachment:delete"}}
    return c.AttachmentScopes
}

func(c Client)permits(scope string)bool{
    fields:=strings.Fields(scope)
    // Three chat, two MCP, three attachment and the registered built-in scopes.
    if len(fields)==0||len(fields)>8+len(builtinScopes){return false}
    seen:=map[string]bool{}
    builtin:=false
    for _,v:=range fields{
        if seen[v]{return false}
        seen[v]=true
        switch v{
        case "session:create","session:read","chat:send":
        case "mcp:discover","mcp:invoke":
            if len(c.MCPScopes)==0&&len(c.MCPPermissions)==0{return false}
        case "attachment:upload","attachment:read","attachment:delete":
            if !slices.Contains(c.attachmentScopes(),v){return false}
        default:
            if builtinScopes[v]==nil||!slices.Contains(c.MCPScopes,v){return false}
            builtin=true
        }
    }
    if builtin||seen["mcp:discover"]||seen["mcp:invoke"]{
        return seen["mcp:discover"]&&seen["mcp:invoke"]&&(builtin||len(c.MCPPermissions)>0)
    }
    return true
}

type Config struct {
    security.Service
    AIServiceURL string
    RedisSocket string
    RedisUser string
    RedisPassword string
    Clients map[string]Client
    ApplicationTargets []ApplicationTarget
    KeyID, IndexKey, StateDir string
    PrivateSocket string
    AgentStatusSocket string
    ConsumerURL string
    AdminListen, AdminKeyHash string
    ResourceSecrets map[string]string
    OIDCProvider, OIDCClient, OIDCSecret, OIDCCAFile string
}

type Server struct {
    cfg Config
    apps registry
    key []byte
    db *redis.Client
    prefix string
    generation string
    eventEpoch string
    replay replayGuard
    login *loginProvider
}

func digest(parts ...string)string{
    raw,_:=json.Marshal(parts)
    sum:=sha256.Sum256(raw)
    return rawURL.EncodeToString(sum[:])
}

// Only public client URLs and OAuth proof targets follow the gateway.
func(c Config)serviceURL()string{
    if c.AIServiceURL!=""{return c.AIServiceURL}
    return c.Origin
}

func(s *Server)AgentStatusSocket()string{return s.cfg.AgentStatusSocket}

func(s *Server)AcceptsAgentPool(issuer,audience string)bool{
    return issuer==s.cfg.Origin&&audience!=""&&len(s.cfg.ResourceSecrets[audience])>=32
}

func New(ctx context.Context,c Config)(*Server,error){
    if c.ConsumerURL!=""&&(!ValidOrigin(c.ConsumerURL)||c.AdminListen==""||c.AdminKeyHash==""){return nil,errors.New("ConsumerURL requires a private HTTPS Console origin and admin listener")}
    if path:=c.AgentStatusSocket;path!=""&&(!filepath.IsAbs(path)||filepath.Clean(path)!=path||path==c.PrivateSocket||path==c.RedisSocket){return nil,errors.New("invalid AgentStatusSocket")}
    if err:=validateOrigin(c.serviceURL());err!=nil{return nil,errors.New("invalid AIServiceURL or default Origin: "+err.Error())}
    key,err:=rawURL.DecodeString(c.IndexKey)
    if err!=nil || len(key)!=32 || (len(c.Clients)==0&&len(c.ApplicationTargets)==0) || !filepath.IsAbs(c.StateDir) || !filepath.IsAbs(c.PrivateSocket){return nil,errors.New("invalid issuer configuration")}
    if _,err=Index(c.KeyID,key,Access,c.IndexKey);err!=nil{return nil,err}
    c.Clients=maps.Clone(c.Clients)
    for id,client:=range c.Clients{
        client.tags,err=parseAgentTags(client.AgentTags)
        if err!=nil{return nil,errors.New("invalid client AgentTags")}
        c.Clients[id]=client
        if !client.validAttachments() || !client.validMCP() || !validClient(id,client.ClientName) || client.Tenant=="" || client.App=="" || client.Audience=="" || len(c.ResourceSecrets[client.Audience])<32{return nil,errors.New("invalid client or audience")}
        if client.Redirect!=""{
            u,e:=url.Parse(client.Redirect)
            if e!=nil || u.Scheme=="" || u.Scheme=="http" || u.User!=nil || u.Opaque!="" || strings.ContainsAny(client.Redirect,"?#"){return nil,errors.New("invalid callback")}
        }
    }
    if err=os.MkdirAll(c.StateDir,0700);err!=nil{return nil,err}
    st,err:=os.Lstat(c.StateDir)
    if err!=nil || !st.IsDir() || st.Mode().Perm()&0077!=0{return nil,errors.New("private issuer state required")}
    s:=&Server{cfg:c,key:key,prefix:"agx:auth:"+digest(c.Origin)+":"}
    if err=s.loadRegistry();err!=nil{return nil,err}
    if c.OIDCProvider!=""{
        s.login,err=newLogin(ctx,c)
        if err!=nil{return nil,err}
    }
    s.db,err=c.Redis()
    if err!=nil{return nil,err}
    // Namespace grants by the Redis process generation. An older RDB loaded
    // by a replacement process must not reactivate consumed refresh tokens.
    generation,err:=redisGeneration(ctx,s.db)
    if err!=nil{s.Close();return nil,err}
    s.generation=generation
    s.replay.file=filepath.Join(c.StateDir,"replay.epoch")
    if err=s.replay.accept(generation,time.Now());err!=nil&&!errors.Is(err,unavailableGeneration){s.Close();return nil,err}
    s.prefix+=generation+":"
    if err=s.initEvents(ctx);err!=nil{s.Close();return nil,err}
    if err=s.loadAgentPolicy(ctx);err!=nil{s.Close();return nil,err}
    return s,nil
}

func redisGeneration(ctx context.Context,client *redis.Client)(string,error){
    info,err:=client.Info(ctx,"server").Result()
    if err!=nil{return "",err}
    for _,line:=range strings.Split(info,"\r\n"){
        if value,ok:=strings.CutPrefix(line,"run_id:");ok && len(value)==40{return value,nil}
    }
    return "",unavailableGeneration
}

var unavailableGeneration=errors.New("issuer Redis generation changed, restart issuer")

func(s *Server)checkGeneration(ctx context.Context)error{
    generation,err:=redisGeneration(ctx,s.db)
    if err!=nil||generation!=s.generation{return unavailableGeneration}
    return s.replay.accept(generation,time.Now())
}

func(s *Server)guardGeneration(next http.Handler)http.Handler{
    return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
        if err:=s.checkGeneration(r.Context());err!=nil{reject(w,err);return}
        next.ServeHTTP(w,r)
    })
}

func(s *Server)Close(){s.db.Close()}

func(s *Server)audit(action string,g Grant){
    log.Printf("event=%s grant=%s subject=%s device=%s",action,g.ID,g.Subject,g.Confirmation["jkt"])
}

func(s *Server)blockReason(g Grant)string{
    for _,kind:=range []string{"grant","device","subject"}{
        value:=blockTarget(g,kind)
        if value==""{return "invalid"}
        if _,err:=os.Stat(filepath.Join(s.cfg.StateDir,kind+"-"+digest(value)));!os.IsNotExist(err){return kind}
    }
    return ""
}

func(s *Server)blocked(g Grant)bool{return s.blockReason(g)!=""}

// Block is a local administrator operation. A durable denial takes precedence
// over any grant restored from Redis.
func Block(dir,kind,value string)error{
    if value=="" || (kind!="grant" && kind!="device" && kind!="subject"){return errors.New("expected grant, device or subject")}
    change,err:=beginChange(dir)
    if err!=nil{return err}
    defer change.Close()
    f,err:=os.OpenFile(filepath.Join(dir,kind+"-"+digest(value)),os.O_CREATE|os.O_WRONLY,0600)
    if err!=nil{return err}
    defer f.Close()
    if err=f.Sync();err!=nil{return err}
    d,err:=os.Open(dir)
    if err!=nil{return err}
    defer d.Close()
    log.Printf("event=block uid=%d kind=%s id=%s",os.Getuid(),kind,digest(value))
    return d.Sync()
}

func respond(w http.ResponseWriter,status int,v any){
    w.Header().Set("Content-Type","application/json")
    w.Header().Set("Cache-Control","no-store")
    w.WriteHeader(status)
    json.NewEncoder(w).Encode(v)
}

func reject(w http.ResponseWriter,err error){
    if errors.Is(err,denied) || errors.Is(err,redis.Nil) || errors.Is(err,security.ErrProof){
        respond(w,400,map[string]string{"error":"invalid_grant"})
    }else{
        respond(w,503,map[string]string{"error":"temporarily_unavailable"})
    }
}

func form(w http.ResponseWriter,r *http.Request)bool{
    r.Body=http.MaxBytesReader(w,r.Body,16384)
    if r.URL.RawQuery!="" || r.ParseForm()!=nil{return false}
    for _,v:=range r.PostForm{if len(v)!=1{return false}}
    return true
}

func (s *Server) Handler()http.Handler{
    mux:=http.NewServeMux()
    mux.HandleFunc("POST /oauth/challenge",s.exchange)
    mux.HandleFunc("POST /oauth/token",s.exchange)
    mux.HandleFunc("POST /oauth/revoke",s.exchange)
    if s.login!=nil{
        mux.HandleFunc("GET /oauth/authorize",s.authorize)
        mux.HandleFunc("GET /oauth/callback",s.callback)
    }
    return s.guardGeneration(mux)
}

var quota=redis.NewScript(`
local count=redis.call('INCR',KEYS[1])
if count==1 then redis.call('EXPIRE',KEYS[1],60) end
return count
`)

func (s *Server) exchange(w http.ResponseWriter,r *http.Request){
    if !form(w,r){reject(w,denied);return}
    f:=r.PostForm
    id:=f.Get("client_id")
    client,ok:=s.registered(id,f.Get("client_name"))
    if !ok || f.Get("resource")!="" && f.Get("resource")!=client.Audience{reject(w,denied);return}
    requested:=f.Get("scope")
    if hasServiceSelector(f){reject(w,denied);return}
    kind:=f.Get("grant_type")
    reauthorize:=kind=="reauthorize"
    if reauthorize&&(r.URL.Path!="/oauth/token"||requested==""||!f.Has("mcp_tools")||f.Get("refresh_token")==""){reject(w,denied);return}
    var tools []string
    if f.Has("mcp_tools"){
        if r.URL.Path!="/oauth/token"||kind!="anonymous"&&kind!="refresh_token"&&kind!="authorization_code"&&!reauthorize{reject(w,denied);return}
        var err error
        tools,err=parseTools(f.Get("mcp_tools"))
        if err!=nil{reject(w,err);return}
    }
    if requested!=""{
        if r.URL.Path!="/oauth/token"||f.Get("grant_type")=="authorization_code"{reject(w,denied);return}
        if tools==nil&&(f.Get("grant_type")!="anonymous"||hasToolScope(requested)||!client.permits(requested)){reject(w,denied);return}
    }
    if len(tools)>0&&(kind=="anonymous"||reauthorize){
        fields:=strings.Fields(requested)
        if !slices.Contains(fields,"mcp:discover")||!slices.Contains(fields,"mcp:invoke"){reject(w,denied);return}
    }
    ctx:=r.Context()
    if r.URL.Path=="/oauth/challenge"{
        jkt:=f.Get("jkt")
        raw,err:=rawURL.DecodeString(jkt)
        if !client.Anonymous || err!=nil || len(raw)!=32 {reject(w,denied);return}
        for key,limit:=range map[string]int{"client:"+id:600,"device:"+jkt:10,"remote:"+requestHost(r):120}{
            count,e:=quota.Run(ctx,s.db,[]string{s.prefix+"rate:"+digest(key)}).Int()
            if e!=nil{reject(w,e);return}
            if count>limit{respond(w,429,map[string]string{"error":"rate_limited"});return}
        }
        nonce,e:=NewCredential()
        if e!=nil{reject(w,e);return}
        k:=s.prefix+"challenge:"+digest(id,client.ClientName,client.flowRevision(),jkt,nonce)
        if e=s.db.Set(ctx,k,"1",time.Minute).Err();e!=nil{reject(w,e);return}
        respond(w,200,map[string]string{"nonce":nonce})
        return
    }
    proof:=r.Header.Get("DPoP")
    nonce:=""
    if r.URL.Path=="/oauth/token" && (kind=="anonymous"||reauthorize){
        nonce=security.ChallengeNonce(proof)
        if !client.Anonymous || nonce==""{reject(w,denied);return}
    }
    if len(r.Header.Values("DPoP"))!=1{reject(w,denied);return}
    thumb,err:=security.VerifyTokenRequest(ctx,proof,s.cfg.serviceURL()+r.URL.Path,nonce,RedisReplayStore{Client:s.db})
    if err!=nil{reject(w,err);return}
    if r.URL.Path=="/oauth/revoke"{
        for _,kind:=range []TokenKind{Access,Refresh}{
            g,e:=s.lookupGrant(ctx,kind,f.Get("token"),id,thumb)
            if errors.Is(e,denied){continue}
            if e!=nil{reject(w,e);return}
            if e=Block(s.cfg.StateDir,"grant",g.ID);e!=nil{reject(w,e);return}
            s.audit("revoked",g)
            break
        }
        w.WriteHeader(204)
        return
    }
    g:=Grant{Revision:client.revision,Authorized:time.Now().Unix(),Issuer:s.cfg.Origin,Audience:client.Audience,App:client.App,Tenant:client.Tenant,Client:id,ClientName:client.ClientName,Scope:scopes,Confirmation:map[string]string{"jkt":thumb},Deadline:time.Now().Add(30*24*time.Hour).Unix()}
    previous:=""
    switch kind{
    case "anonymous","reauthorize":
        err=s.db.GetDel(ctx,s.prefix+"challenge:"+digest(id,client.ClientName,client.flowRevision(),thumb,nonce)).Err()
        if requested!=""{g.Scope=strings.Join(strings.Fields(requested)," ")}
        g.Anonymous=true
        g.Subject=digest("anonymous",client.Tenant,client.App,thumb)
        if err==nil&&reauthorize{
            s.reauthorize(w,r,client,g,tools)
            return
        }
    case "authorization_code":
        g.Subject,g.Scope,err=s.redeem(ctx,f)
    case "refresh_token":
        token:=f.Get("refresh_token")
        g,err=s.lookupGrant(ctx,Refresh,token,id,thumb)
        previous=s.index(Refresh,token)
    default:err=denied
    }
    if err!=nil{reject(w,err);return}
    if client.revision!=g.Revision{reject(w,denied);return}
    if previous==""{g.AgentTags=slices.Clone(client.tags);g.tagEdit=client.tagEdit}
    var access *MCPAccess
    if tools!=nil{
        if previous!=""&&requested!=""{
            // A refresh may narrow the requested scopes, never add authority.
            prior:=strings.Fields(g.Scope)
            subset:=[]string{}
            seen:=map[string]bool{}
            for _,v:=range strings.Fields(requested){
                if seen[v]{reject(w,denied);return}
                seen[v]=true
                if slices.Contains(prior,v){subset=append(subset,v);continue}
                if !toolScope(v){reject(w,denied);return}
            }
            g.Scope=strings.Join(subset," ")
        }
        access,err=client.selectTools(&g,tools)
        if err!=nil{reject(w,err);return}
    }else if hasToolScope(g.Scope)||!client.permits(g.Scope){reject(w,denied);return}
    if previous==""{
        g.ID,err=NewCredential()
        if err!=nil{reject(w,err);return}
    }
    pair,err:=s.issue(ctx,g,previous)
    if err!=nil{reject(w,err);return}
    pair.MCPAccess=access
    respond(w,200,pair)
}

// A fresh challenge authorizes a new tool decision. Only the current credential
// of this anonymous device selects the grant, never a client-supplied grant ID.
func(s *Server)reauthorize(w http.ResponseWriter,r *http.Request,client Client,candidate Grant,tools []string){
    ctx:=r.Context()
    token:=r.PostForm.Get("refresh_token")
    g,_,err:=s.readToken(ctx,Refresh,token,true)
    if g.ID!=""&&(!g.Anonymous||g.Client!=candidate.Client||g.ClientName!=candidate.ClientName||
        g.Confirmation["jkt"]!=candidate.Confirmation["jkt"]||g.Subject!=candidate.Subject){reject(w,denied);return}
    if err==expiredGrant{respond(w,http.StatusGone,map[string]string{"error":"invalid_grant"});return}
    if err==superseded{respond(w,http.StatusConflict,map[string]string{"error":"stale_grant"});return}
    if err!=nil{reject(w,err);return}
    prior:=strings.Fields(g.Scope)
    for _,v:=range strings.Fields(candidate.Scope){
        if !toolScope(v)&&!slices.Contains(prior,v){reject(w,denied);return}
    }
    access,err:=client.selectTools(&candidate,tools)
    if err!=nil{reject(w,err);return}
    before:=g.Tools
    g.Tools,g.Scope=candidate.Tools,candidate.Scope
    pair,err:=s.issueTokens(ctx,g,s.index(Refresh,token),true)
    if err==superseded{respond(w,http.StatusConflict,map[string]string{"error":"stale_grant"});return}
    if err!=nil{reject(w,err);return}
    log.Printf("event=reauthorized grant=%s tools_before=%d tools_after=%d changed=%t",g.ID,len(before),len(g.Tools),!slices.Equal(before,g.Tools))
    pair.MCPAccess=access
    respond(w,200,pair)
}

func(s *Server)lookupGrant(ctx context.Context,kind TokenKind,token,id,thumb string)(Grant,error){
    g,_,err:=s.lookup(ctx,kind,token)
    if err!=nil{return g,err}
    if g.Client!=id || g.Confirmation["jkt"]!=thumb{return g,denied}
    return g,nil
}

func requestHost(r *http.Request) string {
    host,_,_:=net.SplitHostPort(r.RemoteAddr)
    return host
}
