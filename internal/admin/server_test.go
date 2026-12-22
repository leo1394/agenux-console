package admin

import (
    auth "agenux-console/internal/consumerauth"
    "context"
    "encoding/json"
    "net/http"
    "net/http/httptest"
    "strings"
    "os"
    "path/filepath"
    "encoding/base32"
    "testing"
    "time"
)

func TestDashboardRoutes(t *testing.T){
    host:="127.0.0.1:19463"
    c:=&console{address:host}
    for _,path:=range []string{"/","/grants","/grants/sessions","/apps","/apps/"+strings.Repeat("x",43),"/agents","/agents?audience=guard-codex&tag=coding","/security"}{
        res:=httptest.NewRecorder()
        c.ServeHTTP(res,httptest.NewRequest("GET","http://"+host+path,nil))
        if res.Code!=200||res.Header().Get("Cache-Control")!="no-store"||!strings.Contains(res.Body.String(),`src="/console.js"`){t.Fatal("missing dashboard",path,res.Code)}
    }
    for _,path:=range []string{"/apps/invalid","/grants/other","/api/unknown","/apps?tag=coding","/agents?tag=x&tag=y","/agents?token=x","/api/status?tag=coding","/nodes/v1/status?tag=coding","/agents/%2e%2e"}{
        res:=httptest.NewRecorder()
        c.ServeHTTP(res,httptest.NewRequest("GET","http://"+host+path,nil))
        if res.Code!=403&&res.Code!=404{t.Fatal("unexpected route",path,res.Code)}
    }
}

func TestPrivateOperatorSession(t *testing.T){
    key,err:=auth.NewCredential()
    if err!=nil{t.Fatal(err)}
    dir:=t.TempDir()
    if err=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
    host:="127.0.0.1:19463"
    for _,bad:=range []string{"0.0.0.0:8080","localhost:8080","127.0.0.1:0","[::]:2000"}{
        if _,err:=New(nil,bad,KeyHash(key),dir);err==nil{t.Fatal("accepted nonlocal or invalid listener")}
    }
    if _,err:=New(nil,host,"",dir);err==nil{t.Fatal("empty key hash")}
    socket:=os.Getenv("AGENUX_TEST_REDIS_SOCKET")
    if socket==""{t.Skip("requires disposable Redis")}
    cfg:=auth.Config{KeyID:"v1",IndexKey:key,RedisSocket:socket,PrivateSocket:dir+"/private",StateDir:dir,
        ApplicationTargets:[]auth.ApplicationTarget{{Tenant:"test",Audience:"support"}},ResourceSecrets:map[string]string{"support":key}}
    cfg.Origin="https://admin-"+strings.ToLower(key)+".test"
    source,err:=auth.New(context.Background(),cfg)
    if err!=nil{t.Fatal(err)}
    defer func(){source.Close()}()
    srv,err:=New(source,host,KeyHash(key),dir)
    if err!=nil{t.Fatal(err)}
    session:=""
    send:=func(path,origin,hostname,body string,status int)*httptest.ResponseRecorder{
        req:=httptest.NewRequest(http.MethodPost,"http://"+hostname+path,strings.NewReader(body))
        req.Header.Set("Content-Type","application/json")
        req.Header.Set("Origin",origin)
        if session!=""{req.AddCookie(&http.Cookie{Name:cookieName,Value:session})}
        res:=httptest.NewRecorder()
        srv.Handler.ServeHTTP(res,req)
        if res.Code!=status||res.Header().Get("Cache-Control")!="no-store"||strings.Contains(res.Body.String(),key){t.Fatal(path,res.Code)}
        return res
    }
    origin:="http://"+host
    login:=`{"key":"`+key+`"}`
    send("/api/login","https://example.org",host,login,403)
    send("/api/login",origin,"example.org",login,403)
    send("/api/login?secret=x",origin,host,login,403)
    send("/api/login",origin,host,`{"key":"wrong"}`,401)
    send("/api/grants",origin,host,"{}",401)
    send("/api/agents",origin,host,"{}",401)
    send("/api/status",origin,host,"{}",401)
    send("/api/applications",origin,host,"{}",401)
    send("/api/restrict",origin,host,"{}",401)
    send("/api/login",origin,host,login,401)
    send("/api/setup",origin,host,`{"key":"bad"}`,401)
    value:=func(path string,body any,code int,field string)string{
        b,_:=json.Marshal(body)
        w:=send(path,origin,host,string(b),code)
        if field==""{return ""}
        if field=="session"{
            cookies:=w.Result().Cookies()
            if len(cookies)!=1{t.Fatal("missing session cookie")}
            cookie:=cookies[0]
            if cookie.Name!=cookieName||!cookie.HttpOnly||!cookie.Secure||cookie.SameSite!=http.SameSiteStrictMode||cookie.Path!="/api/"||cookie.Domain!=""||cookie.MaxAge!=3600||strings.Contains(w.Body.String(),cookie.Value){t.Fatal("invalid session cookie")}
            return cookie.Value
        }
        var out map[string]any
        if json.Unmarshal(w.Body.Bytes(),&out)!=nil{t.Fatal(path)}
        return out[field].(string)
    }
    ticket:=value("/api/setup",map[string]string{"key":key},200,"ticket")
    if len(ticket)!=43{t.Fatal("ticket")}
    c:=srv.Handler.(*console)
    c.setup.until=time.Now().Add(-time.Minute)
    user:=map[string]string{"username":"operator","password":"aB7!password","ticket":ticket}
    value("/api/enroll",user,410,"")
    user["ticket"]=value("/api/setup",map[string]string{"key":key},200,"ticket")
    value("/api/enroll",map[string]string{"ticket":user["ticket"],"username":"valid","password":"short"},422,"")
    raw:=value("/api/enroll",user,200,"secret")
    secret,err:=base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(raw)
    if err!=nil||len(secret)!=20{t.Fatal("secret")}
    confirm:=map[string]string{"ticket":user["ticket"],"code":"invalid"}
    value("/api/confirm",confirm,401,"")
    if _,err=os.Stat(c.path);!os.IsNotExist(err){t.Fatal("account before MFA")}
    confirm["code"]=totp(secret,time.Now().Unix()/30-1)
    session=value("/api/confirm",confirm,200,"session")
    if len(session)!=43{t.Fatal("no session")}
    source.Close()
    source,err=auth.New(context.Background(),cfg);if err!=nil{t.Fatal(err)}
    srv,err=New(source,host,KeyHash(key),dir);if err!=nil{t.Fatal(err)}
    previous:=int64(3600000)
    send("/api/status","https://example.org",host,"{}",403)
    for i:=0;i<2;i++{
        res:=send("/api/status",origin,host,"{}",200)
        var info sessionInfo
        if json.Unmarshal(res.Body.Bytes(),&info)!=nil||info.Username!="operator"||strings.Contains(res.Body.String(),session)||info.Remaining<=0||info.Remaining>previous{
            t.Fatal("invalid session restoration metadata")
        }
        if res.Header().Get("Set-Cookie")!=""||res.Header().Get("X-Console-Idle-Ms")!=""{t.Fatal("status probe renewed session")}
        previous=info.Remaining
    }
    unconfigured:=send("/api/agents",origin,host,"{}",200)
    if unconfigured.Header().Get("Set-Cookie")!=""||unconfigured.Header().Get("X-Console-Idle-Ms")!=""||!strings.Contains(unconfigured.Body.String(),`"Configured":false`){t.Fatal("agent polling must be passive")}
    send("/api/agents",origin,host,`{"grants":["bad"]}`,400)
    send("/api/agents",origin,host,`{"socket":"/tmp/other"}`,400)
    passive:=send("/api/grants",origin,host,`{"cursor":"0","passive":true}`,200)
    if !strings.Contains(passive.Body.String(),`"stats":`){t.Fatal("missing full statistics")}
    later:=send("/api/grants",origin,host,`{"cursor":"1","passive":true}`,200)
    if strings.Contains(later.Body.String(),`"stats":`){t.Fatal("repeated full scan on pagination")}
    results:=send("/api/grants",origin,host,`{"cursor":"0","passive":true,"query":{"search":"missing","filter":"valid","device":""}}`,200)
    if !strings.Contains(results.Body.String(),`"matched":0`)||!strings.Contains(results.Body.String(),`"items":[]`)||results.Header().Get("Set-Cookie")!=""{t.Fatal("invalid search response")}
    send("/api/grants",origin,host,`{"cursor":"0","query":{"device":"one","filter":"partial"}}`,400)
    send("/api/grants",origin,host,`{"cursor":"invalid","query":{"filter":"all"}}`,400)
    if passive.Header().Get("Set-Cookie")!=""{t.Fatal("page restore renewed session")}
    for path,body:=range map[string]string{"/api/applications":`{"passive":true}`,"/api/sessions":`{"action":"list","passive":true}`}{
        res:=send(path,origin,host,body,200)
        if res.Header().Get("Set-Cookie")!=""||res.Header().Get("X-Console-Idle-Ms")!=""{t.Fatal("navigation renewed session",path)}
    }
    for _,req:=range []struct{path,body string}{
        {"/api/status",`{"activity":true}`},
        {"/api/grants",`{"cursor":"0"}`},
        {"/api/applications","{}"},
        {"/api/sessions",`{"action":"list"}`},
    }{
        res:=send(req.path,origin,host,req.body,200)
        cookies:=res.Result().Cookies()
        if len(cookies)!=1||cookies[0].Value!=session||cookies[0].MaxAge!=3600||!cookies[0].HttpOnly||!cookies[0].Secure||res.Header().Get("X-Console-Idle-Ms")!="3600000"{
            t.Fatal("missing idle renewal",req.path)
        }
    }
    data,err:=os.ReadFile(c.path)
    st,e:=os.Stat(c.path)
    if err!=nil||e!=nil||st.Mode().Perm()!=0600||strings.Contains(string(data),user["password"]){t.Fatal("private storage")}
    send("/api/setup",origin,host,login,409)
    send("/api/login",origin,host,login,401)
    value("/api/confirm",confirm,409,"")
    send("/api/restrict",origin,host,`{"id":"some","kind":"device","subject":"forged"}`,400)
    send("/api/restrict",origin,host,`{"id":"some","kind":"other"}`,400)
    created:=value("/api/applications",map[string]any{"action":"create","client_name":"example","target":cfg.ApplicationTargets[0]},200,"client_id")
    revoke:=map[string]string{"action":"revoke","client_id":created}
    value("/api/applications",revoke,403,"")
    revoke["code"]=confirm["code"]
    value("/api/applications",revoke,403,"")
    if apps,e:=source.Applications();e!=nil||len(apps)!=1||apps[0].Suspended{t.Fatal("application revoked without fresh MFA")}
    logout:=send("/api/logout",origin,host,"{}",204)
    if logout.Result().Cookies()[0].MaxAge>=0{t.Fatal("cookie not cleared")}
    send("/api/status",origin,host,"{}",401)
    send("/api/grants",origin,host,"{}",401)
    srv,err=New(source,host,KeyHash(key),dir)
    if err!=nil{t.Fatal(err)}
    delete(user,"ticket")
    user["code"]=confirm["code"]
    value("/api/login",user,401,"")
    user["code"]=totp(secret,time.Now().Unix()/30)
    value("/api/login",map[string]string{"username":"operator","password":"incorrect","code":user["code"]},401,"")
    session=value("/api/login",user,200,"session")
    value("/api/login",user,401,"")
    revoke["code"]=user["code"]
    value("/api/applications",revoke,403,"")
    revoke["code"]=totp(secret,time.Now().Unix()/30+1)
    value("/api/applications",revoke,200,"")
    revoke["action"]="activate"
    value("/api/applications",revoke,403,"")
    if apps,e:=source.Applications();e!=nil||!apps[0].Suspended{t.Fatal("replayed code activated application")}
    send("/api/sessions",origin,host,`{"action":"all"}`,204)
    send("/api/status",origin,host,"{}",401)
    send("/api/applications",origin,host,"{}",401)
    for i:=0;i<9;i++{send("/api/login",origin,host,`{"key":"wrong"}`,401)}
    send("/api/login",origin,host,login,429)
    if err=os.Remove(filepath.Join(dir,"console-admin.json"));err!=nil{t.Fatal(err)}
    if _,err=New(source,host,KeyHash(key),dir);err==nil{t.Fatal("bootstrap reopened")}
}

func TestTOTPVector(t *testing.T){
    if totp([]byte("12345678901234567890"),1)!="287082"{t.Fatal("RFC 6238")}
}

func TestRedisApplicationMCPAdmin(t *testing.T){
    t.Run("dynamic",func(t *testing.T){testApplicationAdmin(t,false,false)})
    t.Run("static",func(t *testing.T){testApplicationAdmin(t,true,false)})
}

func TestRedisServiceTagAdmin(t *testing.T){
    t.Run("dynamic",func(t *testing.T){testApplicationAdmin(t,false,true)})
    t.Run("static",func(t *testing.T){testApplicationAdmin(t,true,true)})
}

func testApplicationAdmin(t *testing.T,static,tags bool){
    socket:=os.Getenv("AGENUX_TEST_REDIS_SOCKET")
    if socket==""{t.Skip("requires disposable Redis")}
    dir:=t.TempDir()
    if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
    key,err:=auth.NewCredential();if err!=nil{t.Fatal(err)}
    target:=auth.ApplicationTarget{Tenant:"test",Audience:"resource"}
    cfg:=auth.Config{KeyID:"v1",IndexKey:key,RedisSocket:socket,PrivateSocket:dir+"/private",StateDir:dir,
        ApplicationTargets:[]auth.ApplicationTarget{target},ResourceSecrets:map[string]string{"resource":key}}
    cfg.Origin="https://admin-"+strings.ToLower(key)+".test"
    id,err:=auth.NewCredential();if err!=nil{t.Fatal(err)}
    cfg.AIServiceURL="https://gateway.test:9443"
    if static{
        cfg.ApplicationTargets=nil
        cfg.Clients=map[string]auth.Client{id:{ClientName:"conven-guard",Tenant:"test",App:"guard",Audience:"resource",Anonymous:true}}
    }
    ctx:=context.Background()
    source,err:=auth.New(ctx,cfg);if err!=nil{t.Fatal(err)}
    defer source.Close()
    if !static{id,err=source.CreateApplication("test",target);if err!=nil{t.Fatal(err)}}
    profiles,err:=source.Applications();if err!=nil{t.Fatal(err)}
    const host="127.0.0.1:12345"
    srv,err:=New(source,host,KeyHash(key),dir);if err!=nil{t.Fatal(err)}
    c:=srv.Handler.(*console)
    a:=&account{Username:"operator",Secret:make([]byte,20)}
    c.account=a
    token,err:=source.OpenOperator(ctx,a.scope(),"browser");if err!=nil{t.Fatal(err)}
    input:=map[string]any{"action":"mcp","client_id":id,"managed_revision":profiles[0].Revision,"mcp_scopes":[]string{"app:inspect","app:execute","app:snapshot"},"mcp_disabled_tools":[]string{"builtin/app_wait"},"mcp_permissions":map[string][]string{"guard":{"guard_status"}}}
    post:=func(cookie string,status int)string{
        t.Helper()
        data,_:=json.Marshal(input)
        req:=httptest.NewRequest("POST","http://"+host+"/api/applications",strings.NewReader(string(data)))
        req.Header.Set("Content-Type","application/json")
        req.Header.Set("Origin","http://"+host)
        if cookie!=""{req.AddCookie(&http.Cookie{Name:cookieName,Value:cookie})}
        w:=httptest.NewRecorder()
        srv.Handler.ServeHTTP(w,req)
        if w.Code!=status{t.Fatal(w.Code,status)}
        return w.Body.String()
    }
    if tags{
        input=map[string]any{"action":"create","client_name":"other","target":target,"agent_tags":"untrusted"}
        post(token,400)
        input=map[string]any{}
        var rows []struct{URL string `json:"ai_service_url"`;Tags string `json:"agent_tags"`;Revision string `json:"tag_revision"`}
        if json.Unmarshal([]byte(post(token,200)),&rows)!=nil||len(rows)!=1||rows[0].URL!=cfg.AIServiceURL||rows[0].Revision==""||rows[0].Tags!=""{t.Fatal("initial service policy")}
        input=map[string]any{"action":"tags","client_id":id,"tag_revision":rows[0].Revision,"agent_tags":" Team_A, BLUE "}
        post("",401)
        post(token,403)
        input["code"]=totp(a.Secret,time.Now().Unix()/30)
        post(token,200)
        post(token,403)
        policy:=source.ServicePolicy(id)
        if policy.Tags!="blue,team_a"||policy.Revision==rows[0].Revision{t.Fatal("incorrect assignment")}
        input["code"]=totp(a.Secret,time.Now().Unix()/30+1)
        input["agent_tags"]=""
        post(token,400)
        if source.ServicePolicy(id)!=policy{t.Fatal("stale write succeeded")}
        return
    }
    post("",401)
    post(token,403)
    input["action"]="create"
    post(token,400)
    input["action"]="mcp"
    input["code"]=totp(a.Secret,time.Now().Unix()/30)
    post(token,200)
    post(token,403)
    updated,err:=source.Applications()
    if err!=nil||updated[0].Revision==profiles[0].Revision||len(updated[0].DisabledTools)!=1||updated[0].DisabledTools[0]!="builtin/app_wait"||!strings.HasSuffix(updated[0].Scope," app:inspect app:execute app:snapshot")||len(updated[0].MCP["guard"])!=1{t.Fatal("missing permission")}
    input["managed_revision"]=updated[0].Revision
    input["mcp_scopes"]=[]string{}
    input["mcp_disabled_tools"]=[]string{}
    input["mcp_permissions"]=map[string][]string{}
    input["code"]=totp(a.Secret,time.Now().Unix()/30+1)
    post(token,200)
    cleared,err:=source.Applications()
    if err!=nil||len(cleared[0].MCP)>0||strings.Contains(cleared[0].Scope,"mcp:")||strings.Contains(cleared[0].Scope,"app:"){t.Fatal("not cleared")}
}
