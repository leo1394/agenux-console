package consumerauth

import (
    "net/http/httptest"
    "net/url"
    "strings"
    "testing"
)

const testID="1gGYUqgK97lLHZQ5g24gBlWsPq-7EyIpJarwEVDAgZM"
const testName="conven-guard"

func TestClientRegistration(t *testing.T){
    id,err:=NewCredential()
    if err!=nil||!validClient(id,testName)||!validClient(testID,testName){t.Fatal("valid registration rejected")}
    for _,bad:=range []string{"",testName,testID+"=",testID[:42]+"N",strings.Repeat("/",43)}{
        if validClient(bad,testName){t.Fatal("accepted invalid ID")}
    }
    for _,bad:=range []string{"","Guard"," guard","guard/cli","_app",strings.Repeat("a",65)}{
        if validClient(testID,bad){t.Fatal("accepted invalid name")}
    }
    s:=&Server{cfg:Config{Clients:map[string]Client{testID:{ClientName:testName,Anonymous:true},id:{ClientName:"other"}}}}
    for _,path:=range []string{"/oauth/challenge","/oauth/token","/oauth/revoke"}{
        for _,f:=range []url.Values{
            {"client_id":{testID}},{"client_name":{testName}},
            {"client_id":{testID},"client_name":{"other"}},
            {"client_id":{testName},"client_name":{testName}},
            {"client_id":{testID},"client_name":{testName,"other"}},
            {"client_id":{testID,id},"client_name":{testName}},
        }{
            f.Set("jkt",id)
            r:=httptest.NewRequest("POST",path,strings.NewReader(f.Encode()))
            r.Header.Set("Content-Type","application/x-www-form-urlencoded")
            w:=httptest.NewRecorder()
            s.exchange(w,r)
            if w.Code!=400{t.Fatal(path,"accepted invalid registration")}
        }
    }
}
