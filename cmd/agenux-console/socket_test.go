package main

import (
    "net"
    "os"
    "testing"
)

func TestRestart(t *testing.T){
    dir,err:=os.MkdirTemp("/tmp","agx-")
    if err!=nil{t.Fatal(err)}
    defer os.RemoveAll(dir)
    path:=dir+"/private"
    first,err:=listenPrivate(path)
    if err!=nil{t.Fatal(err)}
    first.(*net.UnixListener).SetUnlinkOnClose(false)
    if _,err=listenPrivate(path);err==nil{t.Fatal("replaced live socket")}
    first.Close()
    second,err:=listenPrivate(path)
    if err!=nil{t.Fatal(err)}
    second.Close()
    if err=os.WriteFile(path,nil,0600);err!=nil{t.Fatal(err)}
    if _,err=listenPrivate(path);err==nil{t.Fatal("replaced file")}
}
