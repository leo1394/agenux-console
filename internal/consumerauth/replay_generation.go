package consumerauth

import (
    "errors"
    "os"
    "path/filepath"
    "sync"
    "time"

    security "agenux-console/internal/consumersecurity"
)

// If the replay database was replaced, wait out the full proof lifetime
// before accepting requests. A Console restart cannot shorten the wait.
type replayGuard struct{
    mu sync.Mutex
    file,epoch,next string
    resume time.Time
}

func(p *replayGuard)accept(epoch string,now time.Time)error{
    p.mu.Lock()
    defer p.mu.Unlock()
    if p.epoch==""{
        raw,err:=os.ReadFile(p.file)
        if err==nil{
            if len(raw)!=40{return errors.New("invalid replay generation")}
            p.epoch=string(raw)
        }else if !os.IsNotExist(err){return err}
    }
    if epoch==p.epoch{return nil}
    if p.epoch!=""{
        if epoch!=p.next{p.next=epoch;p.resume=now.Add(security.ProofWindow)}
        if now.Before(p.resume){return unavailableGeneration}
    }
    f,err:=os.CreateTemp(filepath.Dir(p.file),".epoch-")
    if err!=nil{return err}
    defer os.Remove(f.Name())
    if _,err=f.WriteString(epoch);err==nil{err=f.Sync()}
    if f.Close()!=nil || err!=nil || os.Rename(f.Name(),p.file)!=nil{return unavailableGeneration}
    p.epoch=epoch
    p.next=""
    return nil
}
