package main

import (
    auth "agenux-console/internal/consumerauth"
    security "agenux-console/internal/consumersecurity"
    "bytes"
    "context"
    "os"
    "path/filepath"
    "testing"
)

func TestInitConsole(t *testing.T){
    dir:=t.TempDir()
    if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
    path:=filepath.Join(dir,"issuer.json")
    socket:=os.Getenv("AGENUX_TEST_REDIS_SOCKET")
    args:=[]string{"--config",path,"--origin","https://ai.test","--console-url","https://private.test:9444"}
    if socket!=""{args=append(args,"--redis-socket",socket)}
    if err:=initConsole([]string{"--config",path,"--console-url","https://host;cmd"});err==nil{t.Fatal("unsafe host")}
    output:=os.Stdout
    sink,err:=os.CreateTemp(dir,"bootstrap-");if err!=nil{t.Fatal(err)}
    os.Stdout=sink
    err=initConsole(args)
    os.Stdout=output
    sink.Close()
    if err!=nil{t.Fatal(err)}
    var cfg auth.Config
    if err=security.ReadConfig(path,&cfg);err!=nil{t.Fatal(err)}
    if cfg.ConsumerURL!="https://private.test:9444"||cfg.Origin!="https://ai.test"||cfg.IndexKey==cfg.ResourceSecrets["agenux"]||len(cfg.AdminKeyHash)!=43{t.Fatal("bad defaults")}
    before,err:=os.ReadFile(path);if err!=nil{t.Fatal(err)}
    if err=initConsole(args);err==nil{t.Fatal("overwrote config")}
    if after,err:=os.ReadFile(path);err!=nil||!bytes.Equal(after,before){t.Fatal("existing config changed")}
    if socket!=""{
        server,err:=auth.New(context.Background(),cfg)
        if err!=nil{t.Fatal(err)}
        server.Close()
    }
}
