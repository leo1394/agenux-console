package consumerauth

import (
    "bytes"
    "net/http/httptest"
    "path/filepath"
    "os"
    "testing"
    "time"
)

func TestInviteExpiration(t *testing.T){
    dir:=t.TempDir()
    if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
    key,_:=NewCredential()
    cfg:=Config{StateDir:dir,ConsumerURL:"https://console.test",ResourceSecrets:map[string]string{"api":key}}
    cfg.Origin="https://issuer.test"
    nodes:=cfg.Nodes()
    node,code,err:=nodes.Invite("test","api")
    if err!=nil||node.Expires-time.Now().Unix()>300||node.Expires-time.Now().Unix()<295{t.Fatal("invite validity",err)}
    if _,_,err=nodes.Invite("Test","api");err!=ErrNameTaken{t.Fatal("duplicate")}
    if err=nodes.change(func(rows []nodeEntry)([]nodeEntry,error){
        rows[0].Expires=time.Now().Unix()-1
        return rows,nil
    });err!=nil{t.Fatal(err)}
    if _,err=nodes.Bind(code);err!=ErrInvite{t.Fatal("expired code accepted")}
    if _,_,err=nodes.Invite("test","other");err!=ErrNode{t.Fatal("unknown audience")}
    if _,_,err=nodes.Invite("test","api");err!=nil{t.Fatal("expired name reserved")}
}

func TestNodeRefreshConflictAndExpiry(t *testing.T){
    dir:=t.TempDir()
    if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
    key,_:=NewCredential()
    cfg:=Config{StateDir:dir,ConsumerURL:"https://console.test",ResourceSecrets:map[string]string{"api":key}}
    cfg.Origin="https://issuer.test"
    nodes:=cfg.Nodes()
    item,code,err:=nodes.Invite("active","api")
    if err!=nil{t.Fatal(err)}
    bound,err:=nodes.Bind(code)
    if err!=nil{t.Fatal(err)}
    current:=bound.(nodeProfile).Secret
    change:=func(action,secret,candidate string)error{
        req:=httptest.NewRequest("POST","/",nil)
        req.SetBasicAuth("api",secret)
        _,err:=cfg.Nodes().Control(req,action,item.ID,candidate)
        return err
    }
    results:=make(chan string,8)
    for i:=0;i<8;i++{
        go func(){
            candidate,_:=NewCredential()
            err:=change("refresh",current,candidate)
            if err==ErrRotation{results<-"";return}
            if err!=nil{t.Error(err)}
            results<-candidate
        }()
    }
    var winner string
    for i:=0;i<8;i++{
        if got:=<-results;got!=""{
            if winner!=""{t.Fatal("multiple simultaneous rotations")}
            winner=got
        }
    }
    if winner==""{t.Fatal("no winner")}
    raw,err:=os.ReadFile(filepath.Join(dir,"consumers.json"))
    if err!=nil||bytes.Contains(raw,[]byte(winner))||bytes.Contains(raw,[]byte(current)){t.Fatal("stored plaintext")}
    if err=nodes.change(func(rows []nodeEntry)([]nodeEntry,error){
        rows[0].Until=time.Now().Unix()
        return rows,nil
    });err!=nil{t.Fatal(err)}
    if change("commit",winner,"")!=ErrNodeAuth||change("status",current,"")!=nil{t.Fatal("expiry did not preserve original")}
    another,_:=NewCredential()
    if change("refresh",current,another)!=nil||change("cancel",current,winner)!=ErrRotation{t.Fatal("old cancellation crossed rotations")}
    if err=nodes.Remove(item.ID);err!=nil{t.Fatal(err)}
    if change("commit",another,"")!=ErrNodeAuth||change("status",current,"")!=ErrNodeAuth{t.Fatal("operator revocation reversed")}
}
