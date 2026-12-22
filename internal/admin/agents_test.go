package admin

import (
    auth "agenux-console/internal/consumerauth"
    "context"
    "encoding/json"
    "io"
    "net"
    "net/http"
    "net/http/httptest"
    "os"
    "strings"
    "sync/atomic"
    "testing"
)

func TestAgentStatusBoundary(t *testing.T){
    redis:=os.Getenv("AGENUX_TEST_REDIS_SOCKET")
    if redis==""{t.Skip("requires disposable Redis")}
    dir,err:=os.MkdirTemp("/tmp","agent-");if err!=nil{t.Fatal(err)}
    defer os.RemoveAll(dir)
    key,_:=auth.NewCredential()
    grant,_:=auth.NewCredential()
    cfg:=auth.Config{KeyID:"v1",IndexKey:key,RedisSocket:redis,PrivateSocket:dir+"/private",StateDir:dir,AgentStatusSocket:dir+"/status",
        ApplicationTargets:[]auth.ApplicationTarget{{Tenant:"test",Audience:"support"}},ResourceSecrets:map[string]string{"support":key}}
    cfg.Origin="https://admin-"+strings.ToLower(key)+".test"
    source,err:=auth.New(context.Background(),cfg)
    if err!=nil{t.Fatal(err)}
    defer source.Close()
    c:=&console{source:source}
    var mode atomic.Int32
    ln,err:=net.Listen("unix",cfg.AgentStatusSocket);if err!=nil{t.Fatal(err)}
    if err=os.Chmod(cfg.AgentStatusSocket,0660);err!=nil{t.Fatal(err)}
    server:=http.Server{Handler:http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
        body,_:=io.ReadAll(r.Body)
        if r.URL.Path!="/internal/v1/agents"||r.Method!="POST"||strings.Contains(string(body),grant)||!strings.Contains(string(body),KeyHash(grant))||r.Header.Get("Cookie")!=""{t.Error("invalid status query")}
        issuer,audience,ref:=cfg.Origin,"support",KeyHash(grant)
        switch mode.Load(){
        case 1:issuer="https://other.test"
        case 2:audience="other"
        case 3:ref=KeyHash("other")
        case 4:http.Redirect(w,r,"http://localhost/",302);return
        }
        status:=map[string]any{"Instance":"pi-main","Mode":"multiplexed","Slots":2,"Free":1,"Used":[]string{ref},"Credential":"private-only"}
        row:=map[string]any{"ID":"pi","InstanceID":"test","AgentType":"pi","Status":status,"StateDir":dir,"NodeID":"spoof","Node":"spoof"}
        json.NewEncoder(w).Encode(map[string]any{"Issuer":issuer,"Audience":audience,"Agents":[]any{row}})
    })}
    go server.Serve(ln)
    defer server.Close()
    check:=func(want int){
        t.Helper()
        r:=httptest.NewRequest("POST","/api/agents",strings.NewReader(`{"grants":["`+grant+`"]}`))
        r.Header.Set("Cookie","ignore=me")
        w:=httptest.NewRecorder()
        c.agents(w,r)
        body:=w.Body.String()
        if strings.Contains(body,"spoof"){t.Fatal("local replica claimed a bound node")}
        if w.Code!=want||strings.Contains(body,"private-only")||strings.Contains(body,dir)||strings.Contains(body,key)||strings.Contains(body,grant)!=(want==200){t.Fatal("unexpected status result",w.Code)}
    }
    check(200)
    for i:=1;i<=4;i++{mode.Store(int32(i));check(503)}
    mode.Store(0)
    if err=os.Chmod(cfg.AgentStatusSocket,0666);err!=nil{t.Fatal(err)}
    check(503)
}
