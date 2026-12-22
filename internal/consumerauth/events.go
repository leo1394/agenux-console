package consumerauth

import (
    "context"
    "encoding/binary"
    "errors"
    "math"
    "net/http"
    "os"
    "path/filepath"
    "strconv"
    "syscall"
    "time"
)

const changeFile="authorization.version"

// Block also runs in a separate process with Redis offline. Reserve a version
// before publishing any file-backed decision and hold the lock until it is
// visible. A failed write can cause an extra invalidation, never an early one.
func beginChange(dir string)(*os.File,error){
    f,err:=os.OpenFile(filepath.Join(dir,changeFile),os.O_CREATE|os.O_RDWR,0600)
    if err!=nil{return nil,err}
    fail:=func(e error)(*os.File,error){f.Close();return nil,e}
    if err=syscall.Flock(int(f.Fd()),syscall.LOCK_EX);err!=nil{return fail(err)}
    var buf [8]byte
    st,err:=f.Stat()
    if err!=nil{return fail(err)}
    if st.Size()!=0{
        if _,err=f.ReadAt(buf[:],0);err!=nil{return fail(err)}
    }
    n:=binary.BigEndian.Uint64(buf[:])
    if n>=math.MaxInt64{return fail(unavailableGeneration)}
    binary.BigEndian.PutUint64(buf[:],n+1)
    if _,err=f.WriteAt(buf[:],0);err!=nil{return fail(err)}
    if err=f.Sync();err!=nil{return fail(err)}
    return f,nil
}

func(s *Server)eventKey()string{return s.prefix+"authorization-version"}

func(s *Server)initEvents(ctx context.Context)error{
    epoch,err:=NewCredential()
    if err!=nil{return err}
    s.eventEpoch=epoch
    f,err:=beginChange(s.cfg.StateDir)
    if err!=nil{return err}
    if err=f.Close();err!=nil{return err}
    return s.db.Incr(ctx,s.eventKey()).Err()
}

func(s *Server)localCursor()(int64,error){
    f,err:=os.Open(filepath.Join(s.cfg.StateDir,changeFile))
    if err!=nil{return 0,err}
    defer f.Close()
    if err=syscall.Flock(int(f.Fd()),syscall.LOCK_SH|syscall.LOCK_NB);err!=nil{return 0,err}
    var buf [8]byte
    if _,err=f.ReadAt(buf[:],0);err!=nil{return 0,err}
    return int64(binary.BigEndian.Uint64(buf[:])),nil
}

// Both components are monotonic within an issuer lifetime. Refresh changes
// advance the Redis component in the same script as the grant mutation.
func(s *Server)eventCursor(ctx context.Context)(int64,error){
    local,err:=s.localCursor()
    if err!=nil{return 0,err}
    remote,err:=s.db.Get(ctx,s.eventKey()).Int64()
    if err!=nil||local<=0||remote<=0||local>math.MaxInt64-remote{return 0,unavailableGeneration}
    return local+remote,nil
}

type authorizationEvent struct{
    Epoch string `json:"epoch"`
    Cursor int64 `json:"cursor"`
    Reset bool `json:"reset"`
}

func(s *Server)authorizationEvents(w http.ResponseWriter,r *http.Request){
    for k:=range r.PostForm{if k!="epoch"&&k!="cursor"{w.WriteHeader(400);return}}
    epoch,raw:=r.PostForm.Get("epoch"),r.PostForm.Get("cursor")
    var previous int64
    if epoch!=""||raw!=""{
        n,err:=strconv.ParseInt(raw,10,64)
        if epoch==""||len(epoch)>128||err!=nil||n<0||strconv.FormatInt(n,10)!=raw{w.WriteHeader(400);return}
        previous=n
    }
    ctx,cancel:=context.WithTimeout(r.Context(),700*time.Millisecond)
    defer cancel()
    if s.checkGeneration(ctx)!=nil{reject(w,unavailableGeneration);return}
    tick:=time.NewTicker(60*time.Millisecond)
    defer tick.Stop()
    heartbeat:=time.Now().Add(600*time.Millisecond)
    for{
        cursor,err:=s.eventCursor(ctx)
        if err!=nil&&!errors.Is(err,syscall.EWOULDBLOCK){reject(w,unavailableGeneration);return}
        if err==nil&&(epoch!=s.eventEpoch||previous!=cursor||!time.Now().Before(heartbeat)){
            if s.checkGeneration(ctx)!=nil||ctx.Err()!=nil{reject(w,unavailableGeneration);return}
            reset:=epoch!=s.eventEpoch||previous==0||previous>cursor||cursor-previous>1
            respond(w,200,authorizationEvent{s.eventEpoch,cursor,reset})
            return
        }
        select{
        case <-ctx.Done():reject(w,unavailableGeneration);return
        case <-tick.C:
        }
    }
}
