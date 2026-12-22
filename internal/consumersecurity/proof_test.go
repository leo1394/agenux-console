package consumersecurity

import (
    "context"
    "crypto/ecdsa"
    "crypto/elliptic"
    "crypto/rand"
    "crypto/sha256"
    "encoding/json"
    "testing"
    "time"
)

type reservations map[string]bool

func(s reservations)Reserve(_ context.Context,thumb,jti string,_ time.Duration)(bool,error){
    if s[thumb+jti]{return false,nil}
    s[thumb+jti]=true
    return true,nil
}

func TestResourceRequiresBoundProof(t *testing.T){
    key,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader)
    if err!=nil{t.Fatal(err)}
    jwk:=map[string]string{"crv":"P-256","kty":"EC","x":rawURL.EncodeToString(key.X.FillBytes(make([]byte,32))),"y":rawURL.EncodeToString(key.Y.FillBytes(make([]byte,32)))}
    canonical,_:=json.Marshal(jwk)
    thumb:=sha256.Sum256(canonical)
    binding:=rawURL.EncodeToString(thumb[:])
    token:="access-token"
    ath:=sha256.Sum256([]byte(token))
    uri:="https://resource.test/v1/sessions"
    header,_:=json.Marshal(map[string]any{"alg":"ES256","typ":"dpop+jwt","jwk":jwk})
    payload,_:=json.Marshal(map[string]any{"jti":"one","iat":time.Now().Unix(),"htm":"GET","htu":uri,"ath":rawURL.EncodeToString(ath[:])})
    signed:=rawURL.EncodeToString(header)+"."+rawURL.EncodeToString(payload)
    h:=sha256.Sum256([]byte(signed))
    r,s,err:=ecdsa.Sign(rand.Reader,key,h[:])
    if err!=nil{t.Fatal(err)}
    proof:=signed+"."+rawURL.EncodeToString(append(r.FillBytes(make([]byte,32)),s.FillBytes(make([]byte,32))...))
    if got,err:=CheckResource(proof,"GET",uri,token);err!=nil||got!=binding{t.Fatal("invalid local proof check")}
    if _,err=CheckResource(proof,"GET",uri,"another");err==nil{t.Fatal("wrong access token")}
    store:=reservations{}
    ctx:=context.Background()
    for _,tc:=range [][4]string{
        {"GET",uri,"",token},{"GET",uri,binding,""},{"GET",uri,"another",token},
        {"GET",uri,binding,"other"},{"POST",uri,binding,token},{"GET",uri+"/other",binding,token},
    }{
        if VerifyResource(ctx,proof,tc[0],tc[1],tc[2],tc[3],store)==nil{t.Fatal("invalid binding accepted")}
    }
    if err=VerifyResource(ctx,proof,"GET",uri,binding,token,store);err!=nil{t.Fatal(err)}
    if VerifyResource(ctx,proof,"GET",uri,binding,token,store)==nil{t.Fatal("proof replay")}
}
