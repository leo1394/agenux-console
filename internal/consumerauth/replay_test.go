package consumerauth

import (
    "context"
    "crypto/rand"
    "os"
    "path/filepath"
    "strings"
    "sync"
    "testing"
    "time"

    "github.com/redis/go-redis/v9"
)

func TestRedisConcurrentProof(t *testing.T){
    socket:=os.Getenv("AGENUX_TEST_REDIS_SOCKET")
    if socket==""{t.Skip("requires disposable Redis socket")}
    client:=redis.NewClient(&redis.Options{Network:"unix",Addr:socket})
    defer client.Close()
    store:=RedisReplayStore{client}
    var nonce [16]byte
    if _,err:=rand.Read(nonce[:]);err!=nil{t.Fatal(err)}
    jti:=rawURL.EncodeToString(nonce[:])
    var group sync.WaitGroup
    winners:=make(chan bool,16)
    for i:=0;i<cap(winners);i++{
        group.Add(1)
        go func(){
            defer group.Done()
            ok,err:=store.Reserve(context.Background(),strings.Repeat("a",43),jti,time.Minute)
            if err!=nil{t.Error(err)}
            winners<-ok
        }()
    }
    group.Wait();close(winners)
    count:=0;for ok:=range winners{if ok{count++}}
    if count!=1{t.Fatalf("accepted %d concurrent proofs",count)}
}

func TestReplayDatabaseReplacement(t *testing.T){
    p:=replayGuard{file:filepath.Join(t.TempDir(),"epoch")}
    a,b:=strings.Repeat("a",40),strings.Repeat("b",40)
    now:=time.Now()
    if p.accept(a,now)!=nil || p.accept(b,now)==nil{t.Fatal("unexpected generation handling")}
    p=replayGuard{file:p.file}
    if p.accept(b,now)==nil || p.accept(b,now.Add(65*time.Second))==nil{t.Fatal("resumed early")}
    if p.accept(b,now.Add(66*time.Second))!=nil{t.Fatal("did not resume")}
}
