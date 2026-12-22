// Package consumerauth implements credentials for the consumer HTTPS authorization service.
package consumerauth

import (
    "crypto/hmac"
    "crypto/rand"
    "crypto/sha256"
    "crypto/subtle"
    "encoding/base64"
    "errors"
    "strings"
)

var rawURL = base64.RawURLEncoding.Strict()

// VerifyPKCE checks the registered S256 challenge during authorization-code redemption.
func VerifyPKCE(challenge, verifier string) bool {
    if len(verifier)<43 || len(verifier)>128 {return false}
    for i:=0;i<len(verifier);i++ {
        c:=verifier[i]
        if !(c>='a' && c<='z' || c>='A' && c<='Z' || c>='0' && c<='9' || strings.IndexByte("-._~",c)>=0) {return false}
    }
    sum:=sha256.Sum256([]byte(verifier))
    return subtle.ConstantTimeCompare([]byte(rawURL.EncodeToString(sum[:])),[]byte(challenge))==1
}

type TokenKind string
const (
    Access TokenKind = "at"
    Refresh TokenKind = "rt"
    AuthorizationCode TokenKind = "code"
)

func NewCredential()(string,error){
    var secret [32]byte
    if _,err:=rand.Read(secret[:]);err!=nil{return "",err}
    return rawURL.EncodeToString(secret[:]),nil
}

// Index derives the Redis lookup key. The caller selects the server-held key by ID.
func Index(keyID string,key []byte,kind TokenKind,credential string)(string,error){
    if keyID=="" || len(keyID)>64 || strings.ContainsAny(keyID,":\r\n") || len(key)<32 || (kind!=Access && kind!=Refresh && kind!=AuthorizationCode) {
        return "",errors.New("invalid credential index configuration")
    }
    data,err:=rawURL.DecodeString(credential)
    if err!=nil || len(data)!=32 || rawURL.EncodeToString(data)!=credential{return "",errors.New("invalid consumer credential")}
    mac:=hmac.New(sha256.New,key)
    mac.Write([]byte("agenux:consumer:"+keyID+":"+string(kind)+":"))
    mac.Write(data)
    return string(kind)+":"+keyID+":"+rawURL.EncodeToString(mac.Sum(nil)),nil
}
