package consumerauth

import (
    "context"
    "errors"
    "os"
    "strings"
    "sync"
    "testing"
    "time"
)

func TestRedisOperatorSessions(t *testing.T){
    socket:=os.Getenv("AGENUX_TEST_REDIS_SOCKET")
    if socket==""{t.Skip("requires disposable Redis")}
    key,err:=NewCredential()
    if err!=nil{t.Fatal(err)}
    cfg:=Config{KeyID:"test",IndexKey:key,RedisSocket:socket,StateDir:t.TempDir(),PrivateSocket:"/tmp/unused",
        Clients:map[string]Client{testID:{ClientName:testName,Tenant:"t",App:"a",Anonymous:true,Audience:"support"}},ResourceSecrets:map[string]string{"support":key}}
    cfg.Origin="https://sessions-"+strings.ToLower(key)+".test"
    if err=os.Chmod(cfg.StateDir,0700);err!=nil{t.Fatal(err)}
    ctx:=context.Background()
    s,err:=New(ctx,cfg);if err!=nil{t.Fatal(err)}
    defer s.Close()
    account:="admin"
    open:=func()string{
        token,e:=s.OpenOperator(ctx,account,"test");if e!=nil{t.Fatal(e)}
        return token
    }
    first,second:=open(),open()
    if _,err=s.CheckOperator(ctx,"other",first,false);!errors.Is(err,ErrOperatorSession){t.Fatal("cross-account session")}
    state,err:=s.CheckOperator(ctx,account,first,false)
    if err!=nil||state.Remaining<=0||state.Remaining>OperatorIdleTimeout.Milliseconds(){t.Fatal("bad ttl",err)}
    if _,err=s.CheckOperator(ctx,account,state.ID,false);!errors.Is(err,ErrOperatorSession){t.Fatal("public handle accepted as a cookie")}
    prefix:="agx:console:session:"+digest(cfg.Origin,s.generation,account)+":"
    if err=s.db.PExpire(ctx,prefix+"live:"+state.ID,10*time.Second).Err();err!=nil{t.Fatal(err)}
    if state,err=s.CheckOperator(ctx,account,first,false);err!=nil||state.Remaining>10000{t.Fatal("session renewed",err)}
    other,err:=s.CheckOperator(ctx,account,second,false);if err!=nil{t.Fatal(err)}
    if err=s.db.PExpire(ctx,prefix+"live:"+other.ID,15*time.Second).Err();err!=nil{t.Fatal(err)}
    if err=s.db.PExpire(ctx,prefix+"index",20*time.Second).Err();err!=nil{t.Fatal(err)}
    if state,err=s.CheckOperator(ctx,account,first,true);err!=nil||state.Remaining!=3600000{t.Fatal("activity did not reset idle timeout",err)}
    for _,k:=range []string{"index","live:"+state.ID}{
        if ttl,e:=s.db.PTTL(ctx,prefix+k).Result();e!=nil||ttl<59*time.Minute||ttl>time.Hour{t.Fatal("unexpected idle ttl",k,ttl,e)}
    }
    if other,err=s.CheckOperator(ctx,account,second,false);err!=nil||other.Remaining>15000{t.Fatal("another device was renewed",err)}
    if err=s.db.PExpire(ctx,prefix+"live:"+state.ID,0).Err();err!=nil{t.Fatal(err)}
    if _,err=s.CheckOperator(ctx,account,first,false);!errors.Is(err,ErrOperatorSession){t.Fatal("expired session accepted")}
    if _,err=s.CheckOperator(ctx,account,first,true);!errors.Is(err,ErrOperatorSession){t.Fatal("activity revived expired session")}
    if err=s.CloseOperator(ctx,account,first,"",true);!errors.Is(err,ErrOperatorSession){t.Fatal("expired session revoked other sessions")}
    items,err:=s.ListOperators(ctx,account,second)
    if err!=nil||len(items)!=1||!items[0].Current{t.Fatal("expired session listed",err)}
    var wg sync.WaitGroup
    for i:=0;i<36;i++{
        wg.Add(1)
        go func(){
            defer wg.Done()
            _,e:=s.OpenOperator(ctx,account,"test")
            if e!=nil&&!errors.Is(e,ErrOperatorLimit){t.Error(e)}
        }()
    }
    wg.Wait()
    items,err=s.ListOperators(ctx,account,second)
    if err!=nil||len(items)!=32{t.Fatal("session limit",len(items),err)}
    if err=s.CloseOperator(ctx,account,second,"",true);err!=nil{t.Fatal(err)}
    if _,err=s.CheckOperator(ctx,account,second,false);!errors.Is(err,ErrOperatorSession){t.Fatal("logout-all missed caller")}
    if n,e:=s.db.Exists(ctx,prefix+"index").Result();e!=nil||n!=0{t.Fatal("index not cleared",e)}
    if _,err=s.CheckOperator(ctx,account,second,true);!errors.Is(err,ErrOperatorSession){t.Fatal("activity revived revoked session")}
    fresh:=open()
    s.Close()
    if _,err=s.CheckOperator(ctx,account,fresh,false);err==nil{t.Fatal("trusted session without Redis")}
    if _,err=s.OpenOperator(ctx,account,"test");err==nil{t.Fatal("opened session without Redis")}
}
