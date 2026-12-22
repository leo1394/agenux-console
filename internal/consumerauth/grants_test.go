package consumerauth

import (
    "context"
    "errors"
    "os"
    "sync"
    "testing"
    "time"
)

func TestRefreshRace(t *testing.T){
    socket:=os.Getenv("AGENUX_TEST_REDIS_SOCKET")
    if socket==""{t.Skip("requires disposable Redis")}
    key,err:=NewCredential()
    if err!=nil{t.Fatal(err)}
    var cfg Config
    cfg.Origin="https://issuer.test"
    cfg.KeyID="v1"
    cfg.IndexKey=key
    cfg.RedisSocket=socket
    cfg.StateDir=t.TempDir()
    if err=os.Chmod(cfg.StateDir,0700);err!=nil{t.Fatal(err)}
    cfg.PrivateSocket=cfg.StateDir+"/private"
    cfg.Clients=map[string]Client{testID:{ClientName:testName,Tenant:"t",App:"a",Audience:"resource",Anonymous:true}}
    cfg.ResourceSecrets=map[string]string{"resource":key}
    ctx:=context.Background()
    s,err:=New(ctx,cfg)
    if err!=nil{t.Fatal(err)}
    defer s.Close()
    gid,err:=NewCredential()
    if err!=nil{t.Fatal(err)}
    g:=Grant{Scope:scopes,Issuer:cfg.Origin,Client:testID,ClientName:testName,Tenant:"t",App:"a",Audience:"resource",Subject:"user",ID:gid,Deadline:time.Now().Unix()+30*86400,Confirmation:map[string]string{"jkt":"device"}}
    initial,err:=s.issue(ctx,g,"")
    if err!=nil{t.Fatal(err)}
    if _,err=s.lookupGrant(ctx,Refresh,initial.Refresh,testID,"other");!errors.Is(err,denied){t.Fatal("unexpected device accepted")}
    original:=s.cfg.Clients[testID]
    changed:=original
    changed.ClientName="other"
    s.cfg.Clients[testID]=changed
    for kind,token:=range map[TokenKind]string{Access:initial.Access,Refresh:initial.Refresh}{
        if _,_,err=s.lookup(ctx,kind,token);!errors.Is(err,denied){t.Fatal("grant survived name change")}
    }
    s.cfg.Clients[testID]=original
    var wg sync.WaitGroup
    results:=make(chan Tokens,2)
    for i:=0;i<2;i++{
        wg.Add(1)
        go func(){
            defer wg.Done()
            next,err:=s.issue(ctx,g,s.index(Refresh,initial.Refresh))
            if err==nil{results<-next}else if !errors.Is(err,denied){t.Error(err)}
        }()
    }
    wg.Wait()
    if len(results)!=1{t.Fatal("expected one winner")}
    ttl,err:=s.db.TTL(ctx,s.index(Refresh,initial.Refresh)).Result()
    if err!=nil || ttl<29*24*time.Hour{t.Fatal("retired reference did not cover the family lifetime")}
    if _,_,err=s.lookup(ctx,Access,(<-results).Access);!errors.Is(err,denied){t.Fatal("family survived replay")}
}
