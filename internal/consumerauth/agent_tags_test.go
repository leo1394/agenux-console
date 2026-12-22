package consumerauth

import (
    "context"
    "encoding/json"
    "errors"
    "net/http/httptest"
    "net/url"
    "os"
    "slices"
    "strconv"
    "strings"
    "testing"
    "time"
)

func TestServiceTagSyntax(t *testing.T){
    got,err:=parseAgentTags("  Blue , TEAM_x, a-1  ")
    if err!=nil||!slices.Equal(got,[]string{"a-1","blue","team_x"}){t.Fatal(got,err)}
    for _,bad:=range []string{"  ",",",",a","a,","a, ,b","a,A","*","a.*","a b","a/b","_a","3a","K","中文",strings.Repeat("x",64)}{
        if _,e:=parseAgentTags(bad);e==nil{t.Fatal("accepted invalid tag",bad)}
    }
    names:=[]string{strings.Repeat("a",63)}
    for i:=1;i<64;i++{names=append(names,"a"+strconv.Itoa(i))}
    if tags,e:=parseAgentTags(strings.Join(names,","));e!=nil||len(tags)!=64{t.Fatal("valid limit rejected")}
    if _,e:=parseAgentTags(strings.Join(names,",")+",overflow");e==nil{t.Fatal("too many tags")}
    if tags,e:=parseAgentTags("");e!=nil||tags==nil||len(tags)!=0{t.Fatal("empty assignment")}
}

func TestRedisServiceTagLifecycle(t *testing.T){
    socket:=os.Getenv("AGENUX_TEST_REDIS_SOCKET")
    if socket==""{t.Skip("requires disposable Redis")}
    ctx:=context.Background()
    key,err:=NewCredential();if err!=nil{t.Fatal(err)}
    target:=ApplicationTarget{"tenant","resource"}
    cfg:=Config{KeyID:"v1",IndexKey:key,RedisSocket:socket,StateDir:t.TempDir(),PrivateSocket:"/unused",
        ResourceSecrets:map[string]string{"resource":key},ApplicationTargets:[]ApplicationTarget{target},Clients:map[string]Client{}}
    if err=os.Chmod(cfg.StateDir,0700);err!=nil{t.Fatal(err)}
    cfg.Origin="https://tag-"+strings.ToLower(key)+".test"
    client:=Client{ClientName:testName,App:"guard",Tenant:"tenant",Audience:"resource",Anonymous:true,Attachments:true,MCPPermissions:guardPolicy(),}
    var s *Server
    defer func(){if s!=nil{s.Close()}}()
    restart:=func(){
        t.Helper()
        if s!=nil{s.Close()}
        cfg.Clients[testID]=client
        s,err=New(ctx,cfg);if err!=nil{t.Fatal(err)}
    }
    restart()
    issue:=func(id,name string)Tokens{
        t.Helper()
        c,ok:=s.registered(id,name);if !ok{t.Fatal("missing client")}
        gid,e:=NewCredential();if e!=nil{t.Fatal(e)}
        g:=Grant{Client:id,ClientName:name,Revision:c.revision,Issuer:cfg.Origin,Audience:c.Audience,Tenant:c.Tenant,App:c.App,ID:gid,Anonymous:true,Scope:scopes,Subject:"u",Confirmation:map[string]string{"jkt":"device"},Deadline:time.Now().Unix()+3600,AgentTags:c.tags,tagEdit:c.tagEdit}
        p,e:=s.issue(ctx,g,"");if e!=nil{t.Fatal(e)}
        return p
    }
    check:=func(pair Tokens,managed bool,want ...string)Grant{
        t.Helper()
        g,_,e:=s.lookup(ctx,Refresh,pair.Refresh)
        if e!=nil||!slices.Equal(g.AgentTags,want){t.Fatal("refresh decision",e,g.AgentTags)}
        r:=httptest.NewRequest("POST","/oauth/introspect",strings.NewReader(url.Values{"token":{pair.Access}}.Encode()))
        r.Header.Set("Content-Type","application/x-www-form-urlencoded")
        r.SetBasicAuth("resource",key)
        w:=httptest.NewRecorder()
        s.Private(w,r)
        var out struct{Active bool;Managed bool `json:"console_managed"`;Grant}
        if w.Code!=200||json.Unmarshal(w.Body.Bytes(),&out)!=nil||!out.Active||out.Managed!=managed||out.AgentTags==nil||!slices.Equal(out.AgentTags,want)||strings.Contains(w.Body.String(),"agent_ids")||strings.Contains(w.Body.String(),"agent_versions"){t.Fatal("private policy mismatch")}
        return g
    }
    prior:=issue(testID,testName)
    client.AgentTags=" Blue, team_A "
    restart()
    check(prior,false)
    static:=issue(testID,testName)
    check(static,false,"blue","team_a")
    id,e:=s.CreateApplication("managed",target);if e!=nil{t.Fatal(e)}
    empty:=issue(id,"managed")
    set:=func(id,raw string){
        t.Helper()
        p:=s.ServicePolicy(id)
        before,e:=s.eventCursor(ctx);if e!=nil{t.Fatal(e)}
        if e=s.SetApplicationTags(id,p.Revision,raw);e!=nil{t.Fatal(e)}
        after,e:=s.eventCursor(ctx);if e!=nil||after!=before+1{t.Fatal("no invalidation")}
        if s.SetApplicationTags(id,p.Revision,"other")!=ErrApplication{t.Fatal("stale edit")}
    }
    set(id,"Team_A,Green")
    check(empty,true)
    dynamic:=issue(id,"managed")
    check(dynamic,true,"green","team_a")
    policy:=s.ServicePolicy(id)
    if err=s.SetApplicationTags(id,policy.Revision," GREEN , Team_A ");err!=nil||s.ServicePolicy(id)!=policy{t.Fatal("reordered tags changed policy")}
    set(testID,"TEAM_A,red")
    restart()
    reduced:=check(static,false,"team_a")
    fresh,e:=s.issue(ctx,reduced,s.index(Refresh,static.Refresh));if e!=nil{t.Fatal(e)}
    g:=check(fresh,false,"team_a")
    g.AgentTags=append(g.AgentTags,"red")
    if _,e=s.issue(ctx,g,s.index(Refresh,fresh.Refresh));!errors.Is(e,denied){t.Fatal("expanded on refresh")}
    set(testID,"blue,team_a")
    set(id,"Green")
    set(id,"team_a,green")
    restart()
    check(static,false,"team_a")
    check(dynamic,true,"green")
    if c,ok:=s.registered(testID,testName);!ok||!c.Attachments||len(c.MCPPermissions["guard"])!=7{t.Fatal("existing registration changed")}
    set(testID,"")
    set(id,"")
    restart()
    check(fresh,false)
    check(dynamic,true)
    check(issue(testID,testName),false)
    set(id,"team_a")
    check(dynamic,true)
    check(issue(id,"managed"),true,"team_a")
}
