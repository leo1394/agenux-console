package consumerauth

import (
    "context"
    "encoding/json"
    "errors"
    "net/http/httptest"
    "net/url"
    "os"
    "path/filepath"
    "strings"
    "testing"
    "time"
)

func TestRedisApplicationLifecycle(t *testing.T){
    socket:=os.Getenv("AGENUX_TEST_REDIS_SOCKET")
    if socket==""{t.Skip("requires disposable Redis")}
    key,err:=NewCredential();if err!=nil{t.Fatal(err)}
    ctx:=context.Background()
    target:=ApplicationTarget{"tenant","support"}
    cfg:=Config{KeyID:"test",IndexKey:key,RedisSocket:socket,PrivateSocket:"/tmp/unused",StateDir:t.TempDir(),
        Clients:map[string]Client{testID:{ClientName:testName,Tenant:"tenant",App:"guard",Audience:"support",Anonymous:true}},
        ResourceSecrets:map[string]string{"support":key},ApplicationTargets:[]ApplicationTarget{target}}
    cfg.Origin="https://registry-"+strings.ToLower(key)+".test"
    if err=os.Chmod(cfg.StateDir,0700);err!=nil{t.Fatal(err)}
    s,err:=New(ctx,cfg);if err!=nil{t.Fatal(err)}
    defer func(){s.Close()}()
    restart:=func(){
        s.Close()
        next,e:=New(ctx,cfg);if e!=nil{t.Fatal(e)}
        s=next
    }
    if _,err=s.CreateApplication("invalid name",target);!errors.Is(err,ErrApplication){t.Fatal("invalid name")}
    if _,err=s.CreateApplication("trial",ApplicationTarget{"other","support"});!errors.Is(err,ErrApplication){t.Fatal("invalid tenant")}
    id,err:=s.CreateApplication("trial",target)
    if err!=nil||!validClient(id,"trial"){t.Fatal("create",err)}
    if _,err=s.CreateApplication("trial",target);!errors.Is(err,ErrNameTaken){t.Fatal("duplicate name")}
    if _,ok:=s.registered(id,testName);ok{t.Fatal("mismatched registration")}
    c,ok:=s.registered(id,"trial")
    if !ok||!c.Anonymous||c.App!="console-"+id||c.permits("shell:run")||c.permits("attachment:upload"){t.Fatal("unexpected policy")}
    set:=func(client string,active bool){if e:=s.SetApplicationActive(client,active);e!=nil{t.Fatal(e)}}
    issue:=func(client,name,device string)(Grant,Tokens){
        c,ok:=s.registered(client,name);if !ok{t.Fatal("registration missing")}
        gid,e:=NewCredential();if e!=nil{t.Fatal(e)}
        g:=Grant{Issuer:cfg.Origin,Client:client,ClientName:name,Revision:c.revision,Tenant:c.Tenant,App:c.App,Audience:c.Audience,
            ID:gid,Subject:"subject",Anonymous:true,Scope:scopes,Confirmation:map[string]string{"jkt":device},Deadline:time.Now().Unix()+3600}
        pair,e:=s.issue(ctx,g,"");if e!=nil{t.Fatal(e)}
        return g,pair
    }
    check:=func(pair Tokens,active,managed bool){
        t.Helper()
        _,_,e:=s.lookup(ctx,Refresh,pair.Refresh)
        if active&&e!=nil||!active&&!errors.Is(e,denied){t.Fatal("refresh status",e)}
        r:=httptest.NewRequest("POST","/oauth/introspect",strings.NewReader(url.Values{"token":{pair.Access}}.Encode()))
        r.SetBasicAuth("support",key)
        r.Header.Set("Content-Type","application/x-www-form-urlencoded")
        w:=httptest.NewRecorder()
        s.Private(w,r)
        var reply struct{Active bool;Managed bool `json:"console_managed"`;Type string `json:"token_type"`}
        if w.Code!=200||json.Unmarshal(w.Body.Bytes(),&reply)!=nil||reply.Active!=active||reply.Managed!=(active&&managed)||active&&reply.Type!="DPoP"{t.Fatal("introspection",w.Code,reply)}
    }
    old,first:=issue(id,"trial","one")
    _,second:=issue(id,"trial","two")
    _,other:=issue(testID,testName,"one")
    check(first,true,true)
    set(id,false)
    if _,ok=s.registered(id,"trial");ok{t.Fatal("new authorization allowed")}
    check(first,false,true)
    check(second,false,true)
    check(other,true,false)
    restart()
    if _,ok=s.registered(id,"trial");ok{t.Fatal("restart restored suspended app")}
    set(id,true)
    check(first,false,true)
    check(second,false,true)
    if _,err=s.issue(ctx,old,"");!errors.Is(err,denied){t.Fatal("stale exchange succeeded")}
    _,fresh:=issue(id,"trial","one")
    set(id,true)
    set(testID,false)
    restart()
    check(fresh,true,true)
    check(other,false,false)
    set(testID,true)
    check(other,false,false)
    _,renewed:=issue(testID,testName,"one")
    check(renewed,true,false)
    path:=filepath.Join(cfg.StateDir,"applications","registry.json")
    if err=os.Rename(path,path+".missing");err!=nil{t.Fatal(err)}
    if _,err=New(ctx,cfg);err==nil{t.Fatal("missing registry silently reset")}
}
