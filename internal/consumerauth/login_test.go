package consumerauth

import (
    "context"
    "crypto"
    "crypto/rand"
    "crypto/rsa"
    "crypto/sha256"
    "encoding/json"
    "net/http"
    "net/http/httptest"
    "net/url"
    "os"
    "sync/atomic"
    "testing"
    "time"

    "github.com/coreos/go-oidc/v3/oidc"
    "golang.org/x/oauth2"
)

func TestBrowserCodeAndPKCE(t *testing.T){
    socket:=os.Getenv("AGENUX_TEST_REDIS_SOCKET")
    if socket==""{t.Skip("requires disposable Redis")}
    key,err:=rsa.GenerateKey(rand.Reader,2048)
    if err!=nil{t.Fatal(err)}
    var nonce atomic.Value
    const issuer="https://id.example.test"
    upstream:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
        if r.FormValue("code")!="idp-code" || r.FormValue("code_verifier")==""{w.WriteHeader(400);return}
        header:=rawURL.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
        data,_:=json.Marshal(map[string]any{"iss":issuer,"aud":"provider-client","sub":"allowed","exp":time.Now().Unix()+120,"iat":time.Now().Unix(),"nonce":nonce.Load()})
        message:=header+"."+rawURL.EncodeToString(data)
        hash:=sha256.Sum256([]byte(message))
        sig,err:=rsa.SignPKCS1v15(rand.Reader,key,crypto.SHA256,hash[:])
        if err!=nil{t.Error(err);return}
        respond(w,200,map[string]string{"access_token":"test-only","id_token":message+"."+rawURL.EncodeToString(sig)})
    }))
    defer upstream.Close()
    var cfg Config
    cfg.Origin="https://issuer.example.test"
    cfg.AIServiceURL="https://gateway.example.test"
    cfg.KeyID="v1"
    cfg.IndexKey,err=NewCredential()
    if err!=nil{t.Fatal(err)}
    cfg.StateDir=t.TempDir()
    if err=os.Chmod(cfg.StateDir,0700);err!=nil{t.Fatal(err)}
    cfg.RedisSocket=socket
    cfg.PrivateSocket=cfg.StateDir+"/private"
    const redirect="dev.conven.guard.prototype:/oauth/callback"
    cfg.Clients=map[string]Client{testID:{ClientName:testName,Tenant:"t",App:"guard",Audience:"resource",Redirect:redirect,AllowedSubjects:[]string{"allowed"}}}
    cfg.ResourceSecrets=map[string]string{"resource":cfg.IndexKey}
    ctx:=context.WithValue(context.Background(),oauth2.HTTPClient,upstream.Client())
    s,err:=New(ctx,cfg)
    if err!=nil{t.Fatal(err)}
    defer s.Close()
    s.login=&loginProvider{
        oauth:oauth2.Config{ClientID:"provider-client",Endpoint:oauth2.Endpoint{AuthURL:upstream.URL+"/auth",TokenURL:upstream.URL+"/token"}},
        verifier:oidc.NewVerifier(issuer,&oidc.StaticKeySet{PublicKeys:[]crypto.PublicKey{&key.PublicKey}},&oidc.Config{ClientID:"provider-client"}),
    }
    verifier:=oauth2.GenerateVerifier()
    q:=url.Values{"client_id":{testID},"client_name":{testName},"scope":{scopes},"redirect_uri":{redirect},"nonce":{"native"},"state":{"native-state"},"response_type":{"code"},"code_challenge_method":{"S256"},"code_challenge":{oauth2.S256ChallengeFromVerifier(verifier)}}
    mux:=s.Handler()
    for _,names:=range [][]string{nil,{"other"},{testName,testName}}{
        q["client_name"]=names
        bad:=httptest.NewRecorder()
        mux.ServeHTTP(bad,httptest.NewRequest("GET","/oauth/authorize?"+q.Encode(),nil))
        if bad.Code!=400{t.Fatal("authorize accepted wrong client_name")}
    }
    q.Set("client_name",testName)
    for _,field:=range []string{"agent_id","agent_ids","agent_tags","agent_tag","AgentTags","tags"}{
        q.Set(field,"codex-main")
        bad:=httptest.NewRecorder()
        mux.ServeHTTP(bad,httptest.NewRequest("GET","/oauth/authorize?"+q.Encode(),nil))
        if bad.Code!=400{t.Fatal("browser selected a service")}
        q.Del(field)
    }
    start:=httptest.NewRecorder()
    mux.ServeHTTP(start,httptest.NewRequest("GET","/oauth/authorize?"+q.Encode(),nil))
    if start.Code!=302{t.Fatal(start.Code)}
    target,err:=start.Result().Location()
    if err!=nil{t.Fatal(err)}
    nonce.Store(target.Query().Get("nonce"))
    request:=httptest.NewRequest("GET","/oauth/callback?code=idp-code&state="+target.Query().Get("state"),nil).WithContext(ctx)
    request.AddCookie(start.Result().Cookies()[0])
    finish:=httptest.NewRecorder()
    mux.ServeHTTP(finish,request)
    if finish.Code!=302{t.Fatal(finish.Code)}
    callback,err:=finish.Result().Location()
    if err!=nil || callback.Query().Get("state")!="native-state" || callback.Query().Get("iss")!=cfg.Origin{t.Fatal("callback mismatch")}
    q.Set("code",callback.Query().Get("code"))
    q.Set("code_verifier","wrong")
    if _,_,err=s.redeem(ctx,q);err==nil{t.Fatal("wrong verifier accepted")}
    q.Set("code_verifier",verifier)
    q.Set("client_name","other")
    if _,_,err=s.redeem(ctx,q);err==nil{t.Fatal("client substitution accepted")}
    q.Set("client_name",testName)
    if sub,scope,e:=s.redeem(ctx,q);e!=nil || sub=="" || scope!=scopes{t.Fatal("exchange failed",e)}
    if _,_,err=s.redeem(ctx,q);err==nil{t.Fatal("reused code accepted")}
}
