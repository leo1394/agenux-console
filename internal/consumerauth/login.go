package consumerauth

import (
    "context"
    "crypto/tls"
    "crypto/x509"
    "os"
    "encoding/json"
    "errors"
    "net/http"
    "net/url"
    "slices"
    "strings"
    "time"

    security "agenux-console/internal/consumersecurity"
    "github.com/coreos/go-oidc/v3/oidc"
    "golang.org/x/oauth2"
)

type loginProvider struct {
    oauth oauth2.Config
    verifier *oidc.IDTokenVerifier
    client *http.Client
}

func newLogin(ctx context.Context,c Config)(*loginProvider,error){
    if !security.HTTPS(c.OIDCProvider) || c.OIDCClient==""{return nil,errors.New("invalid OIDC settings")}
    transport:=&http.Transport{TLSClientConfig:&tls.Config{MinVersion:tls.VersionTLS12},IdleConnTimeout:time.Minute}
    if c.OIDCCAFile!=""{
        data,err:=os.ReadFile(c.OIDCCAFile)
        pool:=x509.NewCertPool()
        if err!=nil || !pool.AppendCertsFromPEM(data){return nil,errors.New("invalid OIDC provider CA")}
        transport.TLSClientConfig.RootCAs=pool
    }
    client:=&http.Client{Transport:transport,Timeout:10*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
    ctx=oidc.ClientContext(ctx,client)
    provider,err:=oidc.NewProvider(ctx,c.OIDCProvider)
    if err!=nil{return nil,err}
    var metadata struct{Keys string `json:"jwks_uri"`}
    if provider.Claims(&metadata)!=nil || !security.HTTPS(metadata.Keys){return nil,errors.New("expected HTTPS signing keys")}
    endpoint:=provider.Endpoint()
    if !security.HTTPS(endpoint.AuthURL) || !security.HTTPS(endpoint.TokenURL){return nil,errors.New("OIDC endpoints must use HTTPS")}
    conf:=oauth2.Config{Endpoint:endpoint,ClientID:c.OIDCClient,ClientSecret:c.OIDCSecret,Scopes:[]string{oidc.ScopeOpenID},RedirectURL:c.Origin+"/oauth/callback"}
    return &loginProvider{conf,provider.VerifierContext(ctx,&oidc.Config{ClientID:c.OIDCClient}),client},nil
}

type loginAttempt struct {
    Client,ClientName,Redirect,State,Challenge,Scope string
    Nonce,Verifier,Revision string
}

type codeBinding struct {
    Client,ClientName,Redirect,Challenge,Scope,Subject,Revision string
}

func(s *Server)authorize(w http.ResponseWriter,r *http.Request){
    q,err:=url.ParseQuery(r.URL.RawQuery)
    id:=q.Get("client_id")
    client,ok:=s.registered(id,q.Get("client_name"))
    challenge:=q.Get("code_challenge")
    decoded,e:=rawURL.DecodeString(challenge)
    if err!=nil || !ok || hasServiceSelector(q) || client.Redirect=="" || q.Get("redirect_uri")!=client.Redirect ||
        q.Get("response_type")!="code" || q.Get("code_challenge_method")!="S256" ||
        e!=nil || len(decoded)!=32 || q.Get("state")=="" || q.Get("nonce")=="" || len(q.Get("state"))>512 ||
        q.Get("resource")!="" && q.Get("resource")!=client.Audience {reject(w,denied);return}
    for _,v:=range q{if len(v)!=1{reject(w,denied);return}}
    requested:=strings.Fields(q.Get("scope"))
    if len(requested)==0{reject(w,denied);return}
    if !client.permits(q.Get("scope")){reject(w,denied);return}
    browser,err:=NewCredential()
    if err!=nil{reject(w,err);return}
    state:=oauth2.GenerateVerifier()
    attempt:=loginAttempt{id,client.ClientName,client.Redirect,q.Get("state"),challenge,strings.Join(requested," "),oauth2.GenerateVerifier(),oauth2.GenerateVerifier(),client.flowRevision()}
    data,_:=json.Marshal(attempt)
    if err=s.db.Set(r.Context(),s.prefix+"login:"+digest(state,browser),data,5*time.Minute).Err();err!=nil{reject(w,err);return}
    http.SetCookie(w,&http.Cookie{Name:"__Host-agx-login",Value:browser,Path:"/",MaxAge:300,Secure:true,HttpOnly:true,SameSite:http.SameSiteLaxMode})
    target:=s.login.oauth.AuthCodeURL(state,oidc.Nonce(attempt.Nonce),oauth2.S256ChallengeOption(attempt.Verifier))
    w.Header().Set("Cache-Control","no-store")
    http.Redirect(w,r,target,302)
}

func(s *Server)callback(w http.ResponseWriter,r *http.Request){
    cookie,err:=r.Cookie("__Host-agx-login")
    q:=r.URL.Query()
    if err!=nil || hasServiceSelector(q) || len(q["state"])!=1 || len(q["code"])!=1 || q.Has("error"){reject(w,denied);return}
    ctx,cancel:=context.WithTimeout(r.Context(),10*time.Second)
    defer cancel()
    data,err:=s.db.GetDel(ctx,s.prefix+"login:"+digest(q.Get("state"),cookie.Value)).Bytes()
    var attempt loginAttempt
    if err!=nil || json.Unmarshal(data,&attempt)!=nil{reject(w,denied);return}
    client,ok:=s.registered(attempt.Client,attempt.ClientName)
    if !ok||client.flowRevision()!=attempt.Revision||client.Redirect!=attempt.Redirect||!client.permits(attempt.Scope){reject(w,denied);return}
    if s.login.client!=nil{ctx=oidc.ClientContext(ctx,s.login.client)}
    result,err:=s.login.oauth.Exchange(ctx,q.Get("code"),oauth2.VerifierOption(attempt.Verifier))
    if err!=nil{reject(w,denied);return}
    raw,_:=result.Extra("id_token").(string)
    verified,err:=s.login.verifier.Verify(ctx,raw)
    if err!=nil || verified.Nonce!=attempt.Nonce || verified.Subject=="" || !slices.Contains(client.AllowedSubjects,verified.Subject){reject(w,denied);return}
    code,err:=NewCredential()
    if err!=nil{reject(w,err);return}
    sub:=digest("oidc",client.Tenant,client.App,verified.Issuer,verified.Subject)
    rawCode,_:=json.Marshal(codeBinding{attempt.Client,attempt.ClientName,attempt.Redirect,attempt.Challenge,attempt.Scope,sub,attempt.Revision})
    if err=s.db.Set(ctx,s.index(AuthorizationCode,code),rawCode,time.Minute).Err();err!=nil{reject(w,err);return}
    w.Header().Set("Cache-Control","no-store")
    w.Header().Set("Referrer-Policy","no-referrer")
    http.SetCookie(w,&http.Cookie{Name:"__Host-agx-login",Path:"/",Secure:true,HttpOnly:true,MaxAge:-1})
    params:=url.Values{"state":{attempt.State},"code":{code},"iss":{s.cfg.Origin}}
    http.Redirect(w,r,attempt.Redirect+"?"+params.Encode(),302)
}

func(s *Server)redeem(ctx context.Context,f url.Values)(string,string,error){
    key:=s.index(AuthorizationCode,f.Get("code"))
    if key=="" || s.login==nil{return "","",denied}
    var b codeBinding
    data,err:=s.db.Get(ctx,key).Bytes()
    if err!=nil{return "","",err}
    client,ok:=s.registered(f.Get("client_id"),f.Get("client_name"))
    if !ok || json.Unmarshal(data,&b)!=nil || b.Revision!=client.flowRevision() || b.Client!=f.Get("client_id") || b.ClientName!=client.ClientName || b.Redirect!=f.Get("redirect_uri") ||
        b.Redirect!=client.Redirect || !VerifyPKCE(b.Challenge,f.Get("code_verifier")){return "","",denied}
    count,err:=s.db.Del(ctx,key).Result()
    if err!=nil{return "","",err}
    if count!=1{return "","",denied}
    return b.Subject,b.Scope,nil
}
