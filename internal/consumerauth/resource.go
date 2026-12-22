package consumerauth

import (
    security "agenux-console/internal/consumersecurity"
    "crypto/subtle"
    "errors"
    "net/http"
    "time"
)

// Private is served only on the authenticated resource-server listener.
// Introspection can recheck an existing stream. Only authorize consumes a proof.
func(s *Server)Private(w http.ResponseWriter,r *http.Request){
    w.Header().Set("Cache-Control","no-store")
    audience,password,ok:=r.BasicAuth()
    expected:=s.cfg.ResourceSecrets[audience]
    if !ok||len(r.Header.Values("Authorization"))!=1||len(expected)<32||subtle.ConstantTimeCompare([]byte(password),[]byte(expected))!=1{w.WriteHeader(401);return}
    s.resourceDecision(w,r,audience)
}

func(s *Server)resourceDecision(w http.ResponseWriter,r *http.Request,audience string){
    authorize:=r.URL.Path=="/internal/v1/authorize"
    events:=r.URL.Path=="/internal/v1/authorization-events"
    if !authorize&&!events&&r.URL.Path!="/oauth/introspect"{w.WriteHeader(404);return}
    if r.Method!="POST"||r.URL.RawPath!=""||!form(w,r){w.WriteHeader(400);return}
    if events{s.authorizationEvents(w,r);return}
    ctx:=r.Context()
    if err:=s.checkGeneration(ctx);err!=nil{reject(w,err);return}
    token:=r.PostForm.Get("token")
    g,exp,err:=s.lookup(ctx,Access,token)
    inactive:=func(){respond(w,200,map[string]bool{"active":false})}
    if err!=nil&&!errors.Is(err,denied){reject(w,err);return}
    if err!=nil||g.Audience!=audience||exp<=time.Now().Unix(){inactive();return}
    var proofHash string
    if authorize{
        proof,method,uri:=r.PostForm.Get("proof"),r.PostForm.Get("method"),r.PostForm.Get("uri")
        if !security.HTTPS(uri){inactive();return}
        err=security.VerifyResource(ctx,proof,method,uri,g.Confirmation["jkt"],token,RedisReplayStore{Client:s.db})
        if errors.Is(err,security.ErrProof){inactive();return}
        if err!=nil{reject(w,err);return}
        proofHash=security.ProofDigest(proof)
    }
    // A new Redis process between lookup and reservation cannot admit work.
    if err=s.checkGeneration(ctx);err!=nil{reject(w,err);return}
    client,ok:=s.registered(g.Client,g.ClientName)
    if !ok||client.revision!=g.Revision||client.tagEdit!=g.tagEdit{inactive();return}
    permissions:=client.grantPermissions(g)
    respond(w,200,struct{
        Managed bool `json:"console_managed,omitempty"`
        Grant
        Active bool `json:"active"`
        Exp int64 `json:"exp"`
        Type string `json:"token_type"`
        ProofHash string `json:"proof_hash,omitempty"`
        MCP map[string][]string `json:"mcp_permissions,omitempty"`
    }{client.managed,g,true,exp,"DPoP",proofHash,permissions})
}
