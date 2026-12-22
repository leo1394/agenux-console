package consumerauth

import (
    "strings"
    "testing"
)

func TestS256(t *testing.T){
    verifier:="dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    challenge:="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    if !VerifyPKCE(challenge,verifier) || VerifyPKCE(verifier,verifier) || VerifyPKCE(challenge,verifier+"x"){t.Fatal("PKCE binding failed")}
}
func TestCredentialIndex(t *testing.T){
    secret,err:=NewCredential();if err!=nil{t.Fatal(err)}
    key:=[]byte(strings.Repeat("a",32))
    at,err:=Index("v1",key,Access,secret);if err!=nil{t.Fatal(err)}
    rt,err:=Index("v1",key,Refresh,secret);if err!=nil{t.Fatal(err)}
    if strings.Contains(at,secret)||strings.Split(at,":")[2]==strings.Split(rt,":")[2]{t.Fatal("credential index lacks domain separation")}
    if _,err:=Index("v1",key,Access,secret+"\n");err==nil{t.Fatal("accepted noncanonical token")}
}
