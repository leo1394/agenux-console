package consumerauth

import (
    "context"
    "encoding/json"
    "errors"
    "net/http/httptest"
    "net/url"
    "os"
    "strconv"
    "strings"
    "sync"
    "syscall"
    "testing"
    "time"
)

const eventRoute="/internal/v1/authorization-events"

func pollEvents(s *Server,secret,form string)*httptest.ResponseRecorder{
    r:=httptest.NewRequest("POST",eventRoute,strings.NewReader(form))
    r.SetBasicAuth("resource",secret)
    r.Header.Set("Content-Type","application/x-www-form-urlencoded")
    w:=httptest.NewRecorder()
    s.Private(w,r)
    return w
}

func TestEventBoundary(t *testing.T){
    secret,err:=NewCredential();if err!=nil{t.Fatal(err)}
    s:=&Server{cfg:Config{StateDir:t.TempDir(),ResourceSecrets:map[string]string{"resource":secret}}}
    if pollEvents(s,"wrong","").Code!=401{t.Fatal("resource authentication")}
    for _,form:=range []string{"cursor=1","epoch=x","cursor=1&cursor=2&epoch=x","epoch=x&cursor=-1","epoch=x&cursor=9223372036854775808","token=value"}{
        if pollEvents(s,secret,form).Code!=400{t.Fatal("invalid cursor accepted")}
    }
    lock,err:=beginChange(s.cfg.StateDir);if err!=nil{t.Fatal(err)}
    if _,err=s.localCursor();!errors.Is(err,syscall.EWOULDBLOCK){t.Fatal("published before mutation")}
    lock.Close()
    var wg sync.WaitGroup
    for i:=0;i<12;i++{
        wg.Add(1)
        go func(n int){
            defer wg.Done()
            if e:=Block(s.cfg.StateDir,"device",strconv.Itoa(n));e!=nil{t.Error(e)}
        }(i)
    }
    wg.Wait()
    if n,e:=s.localCursor();e!=nil||n!=13{t.Fatal("concurrent changes lost",n,e)}
}

func TestRedisAuthorizationEvents(t *testing.T){
    socket:=os.Getenv("AGENUX_TEST_REDIS_SOCKET")
    if socket==""{t.Skip("requires disposable Redis")}
    ctx:=context.Background()
    key,err:=NewCredential();if err!=nil{t.Fatal(err)}
    target:=ApplicationTarget{"t","resource"}
    cfg:=Config{KeyID:"test",IndexKey:key,RedisSocket:socket,StateDir:t.TempDir(),PrivateSocket:"/unused",
        Clients:map[string]Client{testID:{ClientName:testName,Tenant:"t",App:"guard",Audience:"resource",Anonymous:true,MCPScopes:[]string{"workspace:read"}}},
        ResourceSecrets:map[string]string{"resource":key},ApplicationTargets:[]ApplicationTarget{target}}
    if err=os.Chmod(cfg.StateDir,0700);err!=nil{t.Fatal(err)}
    cfg.Origin="https://events-"+strings.ToLower(key)+".test"
    s,err:=New(ctx,cfg);if err!=nil{t.Fatal(err)}
    defer func(){s.Close()}()
    w:=httptest.NewRecorder()
    s.Handler().ServeHTTP(w,httptest.NewRequest("POST",eventRoute,nil))
    if w.Code!=404{t.Fatal("events exposed publicly")}
    form:=func(e authorizationEvent)string{
        if e.Epoch==""{return "epoch=&cursor="}
        return url.Values{"epoch":{e.Epoch},"cursor":{strconv.FormatInt(e.Cursor,10)}}.Encode()
    }
    read:=func(w *httptest.ResponseRecorder,reset bool)authorizationEvent{
        t.Helper()
        var e authorizationEvent
        var fields map[string]any
        if w.Code!=200||w.Header().Get("Cache-Control")!="no-store"||json.Unmarshal(w.Body.Bytes(),&e)!=nil||
            json.Unmarshal(w.Body.Bytes(),&fields)!=nil||len(fields)!=3||e.Epoch==""||e.Cursor<1||e.Reset!=reset{t.Fatal("event reply",w.Code,e)}
        return e
    }
    poll:=func(e authorizationEvent,reset bool)authorizationEvent{
        t.Helper()
        return read(pollEvents(s,key,form(e)),reset)
    }
    first:=poll(authorizationEvent{},true)
    start:=time.Now()
    same:=poll(first,false)
    if same.Cursor!=first.Cursor||time.Since(start)<500*time.Millisecond||time.Since(start)>750*time.Millisecond{t.Fatal("heartbeat")}
    future:=same
    future.Cursor++
    poll(future,true)
    pending:=make(chan *httptest.ResponseRecorder,1)
    go func(){pending<-pollEvents(s,key,form(first))}()
    time.Sleep(80*time.Millisecond)
    if err=Block(cfg.StateDir,"device","offline");err!=nil{t.Fatal(err)}
    var prev authorizationEvent
    select{
    case w:=<-pending:prev=read(w,false)
    case <-time.After(400*time.Millisecond):t.Fatal("slow invalidation")
    }
    if prev.Cursor!=first.Cursor+1{t.Fatal("block")}
    advance:=func(e error){
        t.Helper()
        if e!=nil{t.Fatal(e)}
        next:=poll(prev,false)
        if next.Epoch!=prev.Epoch||next.Cursor!=prev.Cursor+1{t.Fatal("lost invalidation")}
        prev=next
    }
    issue:=func()(Grant,Tokens){
        gid,e:=NewCredential();if e!=nil{t.Fatal(e)}
        names:=[]string{"builtin/workspace_read","builtin/workspace_list"}
        g:=Grant{Issuer:cfg.Origin,Client:testID,ClientName:testName,Tenant:"t",App:"guard",Subject:gid,Audience:"resource",Scope:scopes+" mcp:discover mcp:invoke workspace:read",Tools:names,ID:gid,Anonymous:true,Deadline:time.Now().Unix()+3600,Confirmation:map[string]string{"jkt":gid}}
        tokens,e:=s.issue(ctx,g,"");if e!=nil{t.Fatal(e)}
        return g,tokens
    }
    for _,kind:=range []string{"grant","device","subject"}{
        g,_:=issue()
        advance(s.Restrict(ctx,g.ID,kind))
    }
    // Two validated manual requests can race with the same refresh token.
    // Only the winner rotates and invalidates caches, even with unchanged tools.
    manual,initial:=issue()
    winners:=make(chan Tokens,2)
    failures:=make(chan error,2)
    for i:=0;i<2;i++{
        go func(){
            pair,e:=s.issueTokens(ctx,manual,s.index(Refresh,initial.Refresh),true)
            if e==nil{winners<-pair}
            failures<-e
        }()
    }
    for i:=0;i<2;i++{
        if e:=<-failures;e!=nil&&!errors.Is(e,superseded){t.Fatal(e)}
    }
    if len(winners)!=1{t.Fatal("expected one atomic reauthorization")}
    advance(nil)
    winner:=<-winners
    if _,_,e:=s.lookup(ctx,Access,initial.Access);!errors.Is(e,denied){t.Fatal("stale access survived reauthorization")}
    if _,e:=s.issue(ctx,manual,s.index(Refresh,initial.Refresh));!errors.Is(e,denied){t.Fatal("late rotation overwrote winner")}
    if g,_,e:=s.lookup(ctx,Access,winner.Access);e!=nil||g.ID!=manual.ID||g.toolRevision!=1{t.Fatal("losing request damaged winner")}
    g,pair:=issue()
    next,e:=s.issue(ctx,g,s.index(Refresh,pair.Refresh));if e!=nil{t.Fatal(e)}
    if n,e:=s.eventCursor(ctx);e!=nil||n!=prev.Cursor{t.Fatal("unchanged refresh")}
    broader:=g
    g.Tools=g.Tools[:1]
    narrowed,err:=s.issue(ctx,g,s.index(Refresh,next.Refresh))
    advance(err)
    if _,err=s.issue(ctx,broader,s.index(Refresh,narrowed.Refresh));!errors.Is(err,denied){t.Fatal("stored tool list expanded")}
    if _,err=s.issue(ctx,g,s.index(Refresh,next.Refresh));!errors.Is(err,denied){t.Fatal("refresh replay")}
    replay:=poll(prev,true)
    if replay.Cursor<=prev.Cursor{t.Fatal("lost replay")}
    prev=replay
    id,err:=s.CreateApplication("trial",target)
    advance(err)
    c,_:=s.registered(id,"trial")
    advance(s.SetApplicationMCP(id,c.editRevision(id),[]string{},guardPolicy()))
    advance(s.SetApplicationActive(id,false))
    c,_=s.registered(testID,testName)
    advance(s.SetApplicationMCPPolicy(testID,c.editRevision(testID),c.MCPScopes,map[string][]string{},[]string{"builtin/workspace_list"}))
    advance(s.SetApplicationActive(testID,false))
    poll(first,true)
    s.Close()
    restarted,err:=New(ctx,cfg);if err!=nil{t.Fatal(err)}
    s=restarted
    now:=poll(prev,true)
    if now.Epoch==prev.Epoch||now.Cursor<=prev.Cursor{t.Fatal("restart did not reset")}
    if err=s.db.Del(ctx,s.eventKey()).Err();err!=nil{t.Fatal(err)}
    if pollEvents(s,key,form(now)).Code!=503{t.Fatal("missing cursor must fail closed")}
}
