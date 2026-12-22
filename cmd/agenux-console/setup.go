package main

import (
    "encoding/json"
    "errors"
    "flag"
    "fmt"
    "os"
    "path/filepath"

    "agenux-console/internal/admin"
    auth "agenux-console/internal/consumerauth"
    security "agenux-console/internal/consumersecurity"
)

func initConsole(args []string)error{
    flags:=flag.NewFlagSet("init",flag.ContinueOnError)
    path:=flags.String("config","","private issuer.json path")
    origin:=flags.String("origin","https://ai.example.org","public AI Service URL")
    console:=flags.String("console-url","https://console.example.org","private HTTPS Console URL")
    redis:=flags.String("redis-socket","/run/redis-issuer/redis.sock","private Redis socket")
    if err:=flags.Parse(args);err!=nil{return err}
    if flags.NArg()!=0||!filepath.IsAbs(*redis)||!auth.ValidOrigin(*origin)||!auth.ValidOrigin(*console){return errors.New("expected HTTPS origins and an absolute Redis socket")}
    if *path==""{
        home,err:=os.UserHomeDir()
        if err!=nil{return err}
        *path=filepath.Join(home,".config","agenux-console","issuer.json")
    }
    file,err:=filepath.Abs(*path)
    if err!=nil{return err}
    dir:=filepath.Dir(file)
    if err=os.MkdirAll(dir,0700);err!=nil{return err}
    st,err:=os.Lstat(dir)
    if err!=nil||!st.IsDir()||st.Mode().Perm()&0022!=0{return errors.New("unsafe configuration directory")}
    index,err:=auth.NewCredential();if err!=nil{return err}
    secret,err:=auth.NewCredential();if err!=nil{return err}
    key,err:=auth.NewCredential();if err!=nil{return err}
    config:=map[string]any{
        "Origin":*origin,"AIServiceURL":*origin,"Listen":"127.0.0.1:19461",
        "ConsumerURL":*console,"AdminListen":"127.0.0.1:19463","AdminKeyHash":admin.KeyHash(key),
        "StateDir":filepath.Join(dir,"issuer-state"),"RedisSocket":*redis,
        "PrivateSocket":filepath.Join(dir,"introspect.sock"),"KeyID":"v1","IndexKey":index,
        "ResourceSecrets":map[string]string{"agenux":secret},
        "ApplicationTargets":[]auth.ApplicationTarget{{Tenant:"default",Audience:"agenux"}},
    }
    data,err:=json.MarshalIndent(config,"","  ")
    if err!=nil{return err}
    f,err:=os.OpenFile(file,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
    if err!=nil{return err}
    if _,err=f.Write(append(data,'\n'));err==nil{err=f.Sync()}
    if e:=f.Close();err==nil{err=e}
    if err!=nil{return err}
    fmt.Println("Created",file)
    fmt.Println("Operator key (save privately, shown once):",key)
    return nil
}

// Local service owner commands are also usable for unattended installation.
// Only the invite operation writes a credential to stdout, suitable for a pipe.
func manageNode(args []string)error{
    usage:=errors.New("usage: agenux-console node CONFIG invite NAME AUDIENCE | list | remove ID")
    if len(args)<2{return usage}
    var cfg auth.Config
    if err:=security.ReadConfig(args[0],&cfg);err!=nil{return err}
    nodes:=cfg.Nodes()
    switch args[1]{
    case "invite":
        if len(args)!=4{return usage}
        _,code,err:=nodes.Invite(args[2],args[3])
        if err!=nil{return err}
        _,err=fmt.Println(code)
        return err
    case "list":
        if len(args)!=2{return usage}
        rows,err:=nodes.List()
        if err!=nil{return err}
        return json.NewEncoder(os.Stdout).Encode(rows)
    case "remove":
        if len(args)!=3{return usage}
        return nodes.Remove(args[2])
    default:return usage
    }
}
