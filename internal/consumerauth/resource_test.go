package consumerauth

import (
    security "agenux-console/internal/consumersecurity"
    "context"
    "crypto/ecdsa"
    "crypto/elliptic"
    "crypto/rand"
    "crypto/sha256"
    "encoding/json"
    "net/http/httptest"
    "net/url"
    "os"
    "slices"
    "strings"
    "testing"
    "time"
)

func TestPrivateResourceAuthorization(t *testing.T){
    t.Run("chat",func(t *testing.T){testPrivateResourceAuthorization(t,false,false)})
    t.Run("missing catalog",func(t *testing.T){testPrivateResourceAuthorization(t,true,false)})
    t.Run("restricted catalog",func(t *testing.T){testPrivateResourceAuthorization(t,true,true)})
}

func testPrivateResourceAuthorization(t *testing.T,restricted,catalog bool){
    socket:=os.Getenv("AGENUX_TEST_REDIS_SOCKET")
    if socket==""{t.Skip("requires disposable Redis")}
    ctx:=context.Background()
    secret,err:=NewCredential();if err!=nil{t.Fatal(err)}
    cfg:=Config{KeyID:"v1",IndexKey:secret,StateDir:t.TempDir(),PrivateSocket:"/unused",
        ResourceSecrets:map[string]string{"resource":secret},Clients:map[string]Client{testID:{ClientName:testName,Tenant:"t",App:"a",Audience:"resource"}}}
    if err=os.Chmod(cfg.StateDir,0700);err!=nil{t.Fatal(err)}
    if catalog{
        c:=cfg.Clients[testID]
        c.AgentTags="coding,private"
        cfg.Clients[testID]=c
    }
    cfg.Origin="https://issuer.test";cfg.RedisSocket=socket
    s,err:=New(ctx,cfg);if err!=nil{t.Fatal(err)};defer s.Close()
    key,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if err!=nil{t.Fatal(err)}
    enc:=rawURL.EncodeToString
    hash:=func(data []byte)string{sum:=sha256.Sum256(data);return enc(sum[:])}
    jwk:=map[string]string{"kty":"EC","crv":"P-256","x":enc(key.X.FillBytes(make([]byte,32))),"y":enc(key.Y.FillBytes(make([]byte,32)))}
    pub,_:=json.Marshal(jwk)
    gid,err:=NewCredential();if err!=nil{t.Fatal(err)}
    g:=Grant{Scope:scopes,Issuer:cfg.Origin,Client:testID,ClientName:testName,Tenant:"t",App:"a",Audience:"resource",Subject:"alice",Deadline:time.Now().Unix()+3600,Confirmation:map[string]string{"jkt":hash(pub)}}
    var expected []string
    if catalog{g.AgentTags=[]string{"private"}}
    if restricted{
        c,_:=s.registered(testID,testName)
        if err=s.SetApplicationMCPPolicy(testID,c.editRevision(testID),[]string{"app:inspect"},guardPolicy(),[]string{"builtin/app_wait"});err!=nil{t.Fatal(err)}
        if err=s.loadRegistry();err!=nil{t.Fatal(err)}
        c,_=s.registered(testID,testName)
        g.Revision=c.revision
        g.Scope+=" mcp:discover mcp:invoke app:inspect"
        expected=[]string{"builtin/app_inspect"}
        if catalog{
            decision,e:=c.selectTools(&g,[]string{"builtin/app_wait","builtin/app_inspect","guard/guard_status"})
            if e!=nil||decision.Status!="partial"||len(decision.Denied)!=1||decision.Denied[0]!="builtin/app_wait"{t.Fatal("wrong decision")}
            expected=append(expected,"guard/guard_status")
        }else{
            g.ID=gid
            if _,e:=s.issue(ctx,g,"");e!=denied{t.Fatal("missing tool catalog accepted")}
            return
        }
    }
    g.ID=gid
    tokens,err:=s.issue(ctx,g,"");if err!=nil{t.Fatal(err)}
    uri:="https://api.test/v1/sessions"
    header,_:=json.Marshal(map[string]any{"alg":"ES256","typ":"dpop+jwt","jwk":jwk})
    payload,_:=json.Marshal(map[string]any{"htm":"GET","htu":uri,"ath":hash([]byte(tokens.Access)),"jti":gid,"iat":time.Now().Unix()})
    signed:=enc(header)+"."+enc(payload);sum:=sha256.Sum256([]byte(signed))
    x,y,err:=ecdsa.Sign(rand.Reader,key,sum[:]);if err!=nil{t.Fatal(err)}
    proof:=signed+"."+enc(append(x.FillBytes(make([]byte,32)),y.FillBytes(make([]byte,32))...))
    const authorize="/internal/v1/authorize"
    const inspect="/oauth/introspect"
    call:=func(path,method,password string)*httptest.ResponseRecorder{
        form:=url.Values{"token":{tokens.Access}}
        if path==authorize{form.Set("method",method);form.Set("uri",uri);form.Set("proof",proof)}
        r:=httptest.NewRequest("POST",path,strings.NewReader(form.Encode()))
        r.SetBasicAuth("resource",password);r.Header.Set("Content-Type","application/x-www-form-urlencoded")
        w:=httptest.NewRecorder();s.Private(w,r);return w
    }
    check:=func(w *httptest.ResponseRecorder,active bool,wantHash string){
        t.Helper()
        var reply struct{Active bool;Tools []string `json:"mcp_tools"`;MCP map[string][]string `json:"mcp_permissions"`;ProofHash string `json:"proof_hash"`}
        if w.Code!=200||w.Header().Get("Cache-Control")!="no-store"||json.Unmarshal(w.Body.Bytes(),&reply)!=nil||reply.Active!=active||reply.ProofHash!=wantHash{t.Fatal("unexpected decision",w.Code,reply.Active)}
        var access struct{Tags []string `json:"agent_tags"`}
        if json.Unmarshal(w.Body.Bytes(),&access)!=nil||strings.Contains(w.Body.String(),"agent_ids")||strings.Contains(w.Body.String(),"agent_versions"){t.Fatal("private policy metadata")}
        if active&&(access.Tags==nil||!slices.Equal(access.Tags,g.AgentTags))||!active&&access.Tags!=nil{t.Fatal("service authorization mismatch")}
        if !active||!restricted{
            if active&&reply.Tools==nil||!active&&reply.Tools!=nil||len(reply.Tools)!=0||reply.MCP!=nil{t.Fatal("tool leakage")}
            return
        }
        if len(reply.Tools)!=len(expected)||len(reply.MCP)!=1||len(reply.MCP["guard"])!=len(expected)-1{t.Fatal("wrong tool count")}
        for _,key:=range expected{if !slices.Contains(reply.Tools,key){t.Fatal("missing tool",key)}}
        if catalog&&reply.MCP["guard"][0]!="guard_status"{t.Fatal("extension escalation")}
    }
    public:=httptest.NewRecorder()
    s.Handler().ServeHTTP(public,httptest.NewRequest("POST",authorize,nil))
    if public.Code!=404||call(authorize,"GET","bad").Code!=401{t.Fatal("private endpoint exposed")}
    check(call(authorize,"POST",secret),false,"")
    check(call(inspect,"",secret),true,"")
    check(call(authorize,"GET",secret),true,security.ProofDigest(proof))
    check(call(authorize,"GET",secret),false,"")
    check(call(inspect,"",secret),true,"")
    if err=Block(cfg.StateDir,"grant",g.ID);err!=nil{t.Fatal(err)}
    check(call(inspect,"",secret),false,"")
    s.generation="different"
    if call(authorize,"GET",secret).Code!=503||call(inspect,"",secret).Code!=503{t.Fatal("stale Redis generation")}
}
