package main

import (
    "context"
    "fmt"
    "log"
    "net"
    "net/http"
    "os"
    "time"

    "agenux-console/internal/admin"
    security "agenux-console/internal/consumersecurity"
    auth "agenux-console/internal/consumerauth"
)

var version="dev"

func main(){
    if len(os.Args)==2&&(os.Args[1]=="--version"||os.Args[1]=="version"){
        fmt.Println("agenux-console",version)
        return
    }
    if len(os.Args)>1&&os.Args[1]=="init"{
        if err:=initConsole(os.Args[2:]);err!=nil{log.Fatal(err)}
        return
    }
    if len(os.Args)>1&&os.Args[1]=="node"{
        if err:=manageNode(os.Args[2:]);err!=nil{log.Fatal(err)}
        return
    }
    if len(os.Args)==2 && os.Args[1]=="client-id"{
        id,err:=auth.NewCredential()
        if err!=nil{log.Fatal(err)}
        fmt.Println(id)
        return
    }
    if len(os.Args)==2 && os.Args[1]=="admin-key"{
        key,err:=auth.NewCredential()
        if err!=nil{log.Fatal(err)}
        fmt.Println("AdminKeyHash:",admin.KeyHash(key))
        fmt.Println("Operator key (save privately):",key)
        return
    }
    if len(os.Args)!=2 && len(os.Args)!=5{log.Fatal("usage: agenux-console --version | init [--config FILE] | node | client-id | admin-key | CONFIG [block grant|device|subject ID]")}
    var c auth.Config
    if err:=security.ReadConfig(os.Args[1],&c);err!=nil{log.Fatalf("%v (service assignment requires AgentTags, AgentIDs is unsupported)",err)}
    if len(os.Args)==5{
        if os.Args[2]!="block"{log.Fatal("unknown operation")}
        if err:=auth.Block(c.StateDir,os.Args[3],os.Args[4]);err!=nil{log.Fatal(err)}
        return
    }
    ctx,cancel:=context.WithTimeout(context.Background(),15*time.Second)
    defer cancel()
    s,err:=auth.New(ctx,c)
    if err!=nil{log.Fatal(err)}
    defer s.Close()
    private,err:=listenPrivate(c.PrivateSocket)
    if err!=nil{log.Fatal(err)}
    defer private.Close()
    if err=os.Chmod(c.PrivateSocket,0660);err!=nil{log.Fatal(err)}
    if c.AdminListen!=""||c.AdminKeyHash!=""{
        console,err:=admin.New(s,c.AdminListen,c.AdminKeyHash,c.StateDir)
        if err!=nil{log.Fatal(err)}
        listener,err:=net.Listen("tcp4",console.Addr)
        if err!=nil{log.Fatal(err)}
        defer listener.Close()
        go func(){log.Fatal(console.Serve(listener))}()
    }
    privateAPI:=http.Server{Handler:http.HandlerFunc(s.Private),ReadTimeout:5*time.Second,WriteTimeout:5*time.Second}
    go func(){log.Fatal(privateAPI.Serve(private))}()
    log.Fatal(c.Serve(s.Handler()))
}
