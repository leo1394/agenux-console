package consumerauth

import (
    "context"
    security "agenux-console/internal/consumersecurity"
    "encoding/json"
    "errors"
    "os"
    "slices"
    "strings"
    "testing"
    "time"
)

func TestRejectServiceIDConfig(t *testing.T){
    config:=t.TempDir()+"/issuer.json"
    if err:=os.WriteFile(config,[]byte(`{"Clients":{"example":{"AgentIDs":[]}}}`),0600);err!=nil{t.Fatal(err)}
    if security.ReadConfig(config,&Config{})==nil{t.Fatal("unsupported service selector accepted")}
}

func TestRedisAgentPolicy(t *testing.T){
    socket:=os.Getenv("AGENUX_TEST_REDIS_SOCKET")
    if socket==""{t.Skip("requires disposable Redis")}
    ctx:=context.Background()
    key,err:=NewCredential();if err!=nil{t.Fatal(err)}
    cfg:=Config{KeyID:"test",IndexKey:key,RedisSocket:socket,StateDir:t.TempDir(),PrivateSocket:"/unused",
        ResourceSecrets:map[string]string{"resource":key},Clients:map[string]Client{}}
    if err=os.Chmod(cfg.StateDir,0700);err!=nil{t.Fatal(err)}
    cfg.Origin="https://agents-"+strings.ToLower(key)+".test"
    c:=Client{ClientName:testName,Tenant:"tenant",App:"guard",Audience:"resource",Anonymous:true}
    var s *Server
    defer func(){if s!=nil{s.Close()}}()
    restart:=func(tags ...string){
        t.Helper()
        old:=""
        if s!=nil{old=s.eventEpoch;s.Close()}
        c.AgentTags=strings.Join(tags,",")
        cfg.Clients[testID]=c
        s,err=New(ctx,cfg)
        if err!=nil{t.Fatal(err)}
        if s.eventEpoch==old{t.Fatal("missing reset")}
    }
    issue:=func()Tokens{
        t.Helper()
        id,e:=NewCredential();if e!=nil{t.Fatal(e)}
        g:=Grant{Issuer:cfg.Origin,Client:testID,ClientName:testName,Audience:"resource",Tenant:"tenant",App:"guard",ID:id,Subject:"subject",Anonymous:true,Scope:scopes,Confirmation:map[string]string{"jkt":"device"},Deadline:time.Now().Unix()+3600,AgentTags:s.cfg.Clients[testID].tags}
        pair,e:=s.issue(ctx,g,"");if e!=nil{t.Fatal(e)}
        return pair
    }
    check:=func(p Tokens,want ...string)Grant{
        t.Helper()
        g,_,e:=s.lookup(ctx,Access,p.Access)
        if e!=nil||g.AgentTags==nil||!slices.Equal(g.AgentTags,want){t.Fatal("wrong access",g.AgentTags,e)}
        r,_,e:=s.lookup(ctx,Refresh,p.Refresh)
        if e!=nil||!slices.Equal(r.AgentTags,want){t.Fatal("wrong refresh",r.AgentTags,e)}
        return r
    }
    restart()
    old:=issue()
    restart("codex-main","pi-fast")
    check(old)
    obsolete:=issue()
    prior:=check(obsolete,"codex-main","pi-fast")
    row:=s.prefix+"grant:"+prior.ID
    raw,e:=s.db.HGet(ctx,row,"binding").Bytes()
    var fields map[string]json.RawMessage
    if e!=nil||json.Unmarshal(raw,&fields)!=nil{t.Fatal("synthetic grant")}
    fields["agent_ids"]=json.RawMessage(`["codex-main"]`)
    for _,mixed:=range []bool{true,false}{
        if !mixed{delete(fields,"agent_tags")}
        data,e:=json.Marshal(fields)
        if e!=nil||s.db.HSet(ctx,row,"binding",data).Err()!=nil{t.Fatal("synthetic ID binding")}
        for k,v:=range map[TokenKind]string{Access:obsolete.Access,Refresh:obsolete.Refresh}{
            if _,_,e=s.lookup(ctx,k,v);!errors.Is(e,denied){t.Fatal("obsolete service claim accepted")}
        }
    }
    a:=issue()
    initial,_:=s.registered(testID,testName)
    restart("codex-main","other")
    changed,_:=s.registered(testID,testName)
    if changed.flowRevision()==initial.flowRevision(){t.Fatal("pending exchange survived policy change")}
    check(a,"codex-main")
    restart("codex-main","pi-fast","other")
    check(a,"codex-main")
    b:=issue()
    check(b,"codex-main","other","pi-fast")
    restart("pi-fast")
    g:=check(b,"pi-fast")
    before,err:=s.eventCursor(ctx);if err!=nil{t.Fatal(err)}
    p,err:=s.issue(ctx,g,s.index(Refresh,b.Refresh));if err!=nil{t.Fatal(err)}
    after,err:=s.eventCursor(ctx);if err!=nil||after!=before+1{t.Fatal("missing narrowing notification")}
    check(b,"pi-fast")
    restart("pi-fast","codex-main")
    expanded:=check(p,"pi-fast")
    expanded.AgentTags=append(expanded.AgentTags,"codex-main")
    if _,err=s.issue(ctx,expanded,s.index(Refresh,p.Refresh));!errors.Is(err,denied){t.Fatal("expanded stored binding")}
    check(p,"pi-fast")
    restart()
    check(a)
    check(p)
    restart("pi-fast")
    check(p)
    check(issue(),"pi-fast")
}
