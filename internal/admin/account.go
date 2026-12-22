package admin

import (
    auth "agenux-console/internal/consumerauth"
    "crypto/hmac"
    "crypto/rand"
    "crypto/sha1"
    "crypto/subtle"
    "encoding/base32"
    "encoding/binary"
    "encoding/json"
    "errors"
    "fmt"
    "net/http"
    "os"
    "path/filepath"
    "regexp"
    "strings"
    "time"
    "unicode/utf8"

    qrcode "github.com/skip2/go-qrcode"
    "golang.org/x/crypto/argon2"
)

type account struct {
    Version int
    Username string
    Salt,Verifier,Secret []byte
    LastStep int64
}

type enrollment struct {
    ticketHash string
    until time.Time
    pending *account
}

var username=regexp.MustCompile("^[a-zA-Z0-9._-]{3,32}$")
var invalidState=errors.New("invalid private Console administrator state")

func loadAccount(path string)(*account,error){
    st,err:=os.Lstat(path)
    if os.IsNotExist(err){
        if _,e:=os.Lstat(path+".initialized");os.IsNotExist(e){return nil,nil}
        return nil,invalidState
    }
    if err!=nil||!st.Mode().IsRegular()||st.Mode().Perm()!=0600||st.Size()>4096{return nil,invalidState}
    data,err:=os.ReadFile(path)
    var a account
    if err!=nil||json.Unmarshal(data,&a)!=nil||a.Version!=1||!username.MatchString(a.Username)||
        len(a.Salt)!=16||len(a.Verifier)!=32||len(a.Secret)!=20||a.LastStep<=0{return nil,invalidState}
    return &a,nil
}

// Create without clobbering an existing administrator. Persist the consumed
// time step before handing out a session, including on the first sign-in.
func saveAccount(path string,a *account,first bool)error{
    data,err:=json.Marshal(a)
    if err!=nil{return err}
    dir:=filepath.Dir(path)
    f,err:=os.CreateTemp(dir,".admin-")
    if err!=nil{return err}
    defer os.Remove(f.Name())
    if _,err=f.Write(data);err==nil{err=f.Sync()}
    if e:=f.Close();err==nil{err=e}
    if err!=nil{return err}
    if first{
        if err=os.Link(f.Name(),path);err!=nil{return err}
        if err=os.WriteFile(path+".initialized",[]byte("1\n"),0600);err!=nil{return err}
    }else if err=os.Rename(f.Name(),path);err!=nil{return err}
    parent,err:=os.Open(dir)
    if err!=nil{return err}
    defer parent.Close()
    return parent.Sync()
}

func validPassword(password string)bool{
    n:=utf8.RuneCountInString(password)
    if n<12||n>128{return false}
    var mask int
    for _,r:=range password{
        switch {
        case r>='a'&&r<='z':mask|=1
        case r>='A'&&r<='Z':mask|=2
        case r>='0'&&r<='9':mask|=4
        case r>32&&r<127:mask|=8
        }
    }
    return mask==15
}

func passwordHash(password string,salt []byte)[]byte{
    return argon2.IDKey([]byte(password),salt,3,64*1024,1,32)
}

// RFC 6238, SHA-1 with 30-second steps for authenticator interoperability.
func totp(secret []byte,step int64)string{
    h:=hmac.New(sha1.New,secret)
    h.Write(binary.BigEndian.AppendUint64(nil,uint64(step)))
    sum:=h.Sum(nil)
    offset:=sum[len(sum)-1]&15
    return fmt.Sprintf("%06d",(binary.BigEndian.Uint32(sum[offset:])&0x7fffffff)%1000000)
}

func(a *account)match(code string,now time.Time)int64{
    step:=now.Unix()/30
    for _,i:=range []int64{step,step-1,step+1}{
        if subtle.ConstantTimeCompare([]byte(totp(a.Secret,i)),[]byte(code))==1{
            if i>a.LastStep{return i}
            return 0
        }
    }
    return 0
}

type credentials struct{Key,Ticket,Username,Password,Code string}

func(a *account)scope()string{
    return KeyHash(a.Username+string(a.Salt)+string(a.Verifier)+string(a.Secret))
}

func deviceName(agent string)string{
    browser,platform:="浏览器","未知系统"
    for _,pair:=range [][2]string{{"Edg/","Edge"},{"Firefox/","Firefox"},{"FxiOS/","Firefox"},{"Chrome/","Chrome"},{"CriOS/","Chrome"},{"Safari/","Safari"}}{
        if strings.Contains(agent,pair[0]){browser=pair[1];break}
    }
    for _,pair:=range [][2]string{{"iPhone","iOS"},{"iPad","iPadOS"},{"Android","Android"},{"Macintosh","macOS"},{"Windows","Windows"},{"Linux","Linux"}}{
        if strings.Contains(agent,pair[0]){platform=pair[1];break}
    }
    return browser+" · "+platform
}

func(c *console)limited(now time.Time)bool{
    if now.Sub(c.since)>=time.Minute{c.since=now;c.attempts=0}
    return c.attempts>=10
}

func(c *console)changeApplication(code string,apply func()error)(int,error){
    c.mu.Lock();defer c.mu.Unlock()
    now:=time.Now()
    if c.limited(now){return 429,nil}
    if c.account==nil{return 401,nil}
    step:=c.account.match(code,now)
    if step==0{c.attempts++;return 403,nil}
    next:=*c.account
    next.LastStep=step
    if err:=saveAccount(c.path,&next,false);err!=nil{return 503,nil}
    c.account=&next
    c.attempts=0
    return 0,apply()
}

func(c *console)authenticate(w http.ResponseWriter,r *http.Request,p credentials)(int,any){
    path:=r.URL.Path
    c.mu.Lock();defer c.mu.Unlock()
    now:=time.Now()
    if !now.Before(c.setup.until){c.setup=enrollment{}}
    if c.limited(now){return 429,nil}
    denied:=func()(int,any){c.attempts++;return 401,nil}
    var a *account
    if c.account==nil{
        if path=="/api/setup"{
            if len(p.Key)!=43||subtle.ConstantTimeCompare([]byte(KeyHash(p.Key)),[]byte(c.hash))!=1{return denied()}
            ticket,err:=auth.NewCredential()
            if err!=nil{return 503,nil}
            c.setup=enrollment{ticketHash:KeyHash(ticket),until:now.Add(10*time.Minute)}
            return 200,map[string]string{"ticket":ticket}
        }
        if path=="/api/login"{return denied()}
        if len(p.Ticket)!=43||subtle.ConstantTimeCompare([]byte(KeyHash(p.Ticket)),[]byte(c.setup.ticketHash))!=1{return 410,nil}
        if path=="/api/enroll"{
            if !username.MatchString(p.Username)||!validPassword(p.Password){return 422,nil}
            a=&account{Version:1,Username:p.Username,Salt:make([]byte,16),Secret:make([]byte,20)}
            if _,err:=rand.Read(a.Salt);err!=nil{return 503,nil}
            if _,err:=rand.Read(a.Secret);err!=nil{return 503,nil}
            a.Verifier=passwordHash(p.Password,a.Salt)
            secret:=base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(a.Secret)
            uri:="otpauth://totp/Agenux:"+a.Username+"?secret="+secret+"&issuer=Agenux&algorithm=SHA1&digits=6&period=30"
            qr,err:=qrcode.New(uri,qrcode.Medium)
            if err!=nil{return 503,nil}
            c.setup.pending=a
            return 200,map[string]any{"secret":secret,"qr":qr.Bitmap()}
        }
        if path!="/api/confirm"||c.setup.pending==nil{return 410,nil}
        a=c.setup.pending
    }else{
        if path!="/api/login"{return 409,nil}
        a=c.account
        if p.Password==""||p.Username==""||len(p.Code)!=6{return denied()}
        if subtle.ConstantTimeCompare(passwordHash(p.Password,a.Salt),a.Verifier)!=1||a.Username!=p.Username{return denied()}
    }
    step:=a.match(p.Code,time.Now())
    if step==0{return denied()}
    token,err:=c.source.OpenOperator(r.Context(),a.scope(),deviceName(r.UserAgent()))
    if errors.Is(err,auth.ErrOperatorLimit){return 429,nil}
    if err!=nil{return 503,nil}
    next:=*a
    next.LastStep=step
    if err=saveAccount(c.path,&next,c.account==nil);err!=nil{
        _=c.source.CloseOperator(r.Context(),a.scope(),token,"",false)
        return 503,nil
    }
    c.account=&next
    c.setup=enrollment{}
    c.hash=""
    c.attempts=0
    setSessionCookie(w,token)
    return http.StatusOK,sessionInfo{Username:a.Username,Remaining:auth.OperatorIdleTimeout.Milliseconds()}
}
