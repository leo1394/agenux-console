package consumersecurity

import (
    "context"
    "crypto/ecdsa"
    "crypto/elliptic"
    "crypto/sha256"
    "crypto/subtle"
    "encoding/json"
    "encoding/base64"
    "errors"
    "math/big"
    "strings"
    "time"
)

var rawURL = base64.RawURLEncoding.Strict()

var ErrProof = errors.New("invalid device proof")

// ProofReplayStore reserves the (thumbprint, jti) pair atomically until expiry.
type ProofReplayStore interface {
    Reserve(context.Context,string,string,time.Duration)(bool,error)
}

type proofTarget struct {
    Method string
    // URI is the configured public endpoint, excluding query and fragment.
    URI string
    Thumbprint string
    AccessToken string
    Nonce string
}

const ProofWindow=66*time.Second

// CheckResource verifies the signed request locally. The caller still needs
// Console's binding and single-use decision before it can grant access.
func CheckResource(proof,method,uri,token string)(string,error){
    if token==""{return "",ErrProof}
    thumb,_,err:=checkProof(proof,proofTarget{Method:method,URI:uri,AccessToken:token},time.Now())
    return thumb,err
}

// VerifyResource consumes the proof only after the token key binding matches.
func VerifyResource(ctx context.Context,proof,method,uri,thumb,token string,replay ProofReplayStore)error{
    if thumb==""||token==""{return ErrProof}
    _,err:=verifyProof(ctx,proof,proofTarget{Method:method,URI:uri,Thumbprint:thumb,AccessToken:token},replay)
    return err
}

func VerifyTokenRequest(ctx context.Context,proof,uri,nonce string,replay ProofReplayStore)(string,error){
    return verifyProof(ctx,proof,proofTarget{Method:"POST",URI:uri,Nonce:nonce},replay)
}

func verifyProof(ctx context.Context,compact string,target proofTarget,replay ProofReplayStore)(string,error){
    if replay==nil{return "",ErrProof}
    thumb,id,err:=checkProof(compact,target,time.Now())
    if err!=nil{return "",err}
    reserved,err:=replay.Reserve(ctx,thumb,id,ProofWindow)
    if err!=nil{return "",err}
    if !reserved{return "",ErrProof}
    return thumb,nil
}

// ProofDigest binds a private authorization reply to the submitted proof.
func ProofDigest(proof string)string{
    sum:=sha256.Sum256([]byte(proof))
    return rawURL.EncodeToString(sum[:])
}

// ChallengeNonce extracts an untrusted lookup hint. VerifyTokenRequest authenticates it.
func ChallengeNonce(proof string) string {
    fields:=strings.Split(proof,".")
    if len(fields)!=3 || len(proof)>8192{return ""}
    raw,err:=rawURL.DecodeString(fields[1])
    var claims struct{Nonce string}
    if err!=nil || json.Unmarshal(raw,&claims)!=nil || len(claims.Nonce)!=43{return ""}
    return claims.Nonce
}

func checkProof(compact string,target proofTarget,now time.Time)(string,string,error){
    if len(compact)>8192 || target.Method=="" || !strings.HasPrefix(target.URI,"https://"){return "","",ErrProof}
    parts:=strings.Split(compact,".")
    if len(parts)!=3{return "","",ErrProof}
    decode:=func(s string)([]byte,error){
        b,err:=rawURL.DecodeString(s)
        if err!=nil || rawURL.EncodeToString(b)!=s{return nil,ErrProof}
        return b,nil
    }
    header,err:=decode(parts[0]);if err!=nil{return "","",ErrProof}
    var h struct{Alg,Typ string; JWK map[string]string; Crit json.RawMessage}
    if json.Unmarshal(header,&h)!=nil || h.Alg!="ES256" || h.Typ!="dpop+jwt" || h.Crit!=nil{return "","",ErrProof}
    k:=h.JWK
    if len(k)!=4 || k["kty"]!="EC" || k["crv"]!="P-256"{return "","",ErrProof}
    x,err:=decode(k["x"]);if err!=nil||len(x)!=32{return "","",ErrProof}
    y,err:=decode(k["y"]);if err!=nil||len(y)!=32{return "","",ErrProof}
    pub:=ecdsa.PublicKey{Curve:elliptic.P256(),X:new(big.Int).SetBytes(x),Y:new(big.Int).SetBytes(y)}
    if !pub.Curve.IsOnCurve(pub.X,pub.Y){return "","",ErrProof}
    signature,err:=decode(parts[2]);if err!=nil||len(signature)!=64{return "","",ErrProof}
    digest:=sha256.Sum256([]byte(parts[0]+"."+parts[1]))
    if !ecdsa.Verify(&pub,digest[:],new(big.Int).SetBytes(signature[:32]),new(big.Int).SetBytes(signature[32:])){return "","",ErrProof}
    canonical,_:=json.Marshal(k)
    sum:=sha256.Sum256(canonical)
    thumb:=rawURL.EncodeToString(sum[:])
    if target.Thumbprint!="" && thumb!=target.Thumbprint{return "","",ErrProof}
    payload,err:=decode(parts[1]);if err!=nil{return "","",ErrProof}
    var p struct{Htm,Htu,Jti,Ath,Nonce string; Iat int64}
    if json.Unmarshal(payload,&p)!=nil || p.Htm!=target.Method || p.Htu!=target.URI || p.Nonce!=target.Nonce || p.Jti=="" || len(p.Jti)>256 || p.Iat<now.Unix()-60 || p.Iat>now.Unix()+5{return "","",ErrProof}
    expected:=""
    if target.AccessToken!=""{tokenHash:=sha256.Sum256([]byte(target.AccessToken));expected=rawURL.EncodeToString(tokenHash[:])}
    if subtle.ConstantTimeCompare([]byte(expected),[]byte(p.Ath))!=1{return "","",ErrProof}
    return thumb,p.Jti,nil
}
