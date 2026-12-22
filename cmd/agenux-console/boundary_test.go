package main

import (
    "os"
    "strings"
    "testing"
)

func TestIndependentIssuerModule(t *testing.T){
    mod,err:=os.ReadFile("../../go.mod");if err!=nil{t.Fatal(err)}
    for _,field:=range strings.Fields(string(mod)){
        if field=="agenux-cli"||strings.HasPrefix(field,"agenux-cli/")||strings.HasPrefix(field,"../"){
            t.Fatal("Console cannot require the resource server or a sibling checkout")
        }
    }
}
