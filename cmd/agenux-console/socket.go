package main

import (
    "errors"
    "net"
    "os"
    "path/filepath"
    "syscall"
    "time"
)

// The parent directory must only be writable by the issuer. Serialize
// recovery after an unclean shutdown without unlinking a live listener.
func listenPrivate(path string)(net.Listener,error){
    dir,err:=os.Lstat(filepath.Dir(path))
    if err!=nil || !dir.IsDir() || dir.Mode().Perm()&0022!=0{return nil,errors.New("unsafe introspection socket directory")}
    lock,err:=os.Open(filepath.Dir(path))
    if err!=nil{return nil,err}
    defer lock.Close()
    if err=syscall.Flock(int(lock.Fd()),syscall.LOCK_EX|syscall.LOCK_NB);err!=nil{return nil,err}
    if st,err:=os.Lstat(path);err==nil{
        if st.Mode()&os.ModeSocket==0{return nil,errors.New("occupied introspection path")}
        conn,err:=net.DialTimeout("unix",path,time.Second)
        if err==nil{conn.Close();return nil,errors.New("introspection already active")}
        if !errors.Is(err,syscall.ECONNREFUSED){return nil,err}
        if err=os.Remove(path);err!=nil{return nil,err}
    }else if !os.IsNotExist(err){return nil,err}
    return net.Listen("unix",path)
}
