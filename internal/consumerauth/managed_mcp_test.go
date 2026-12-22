package consumerauth

import (
    "context"
    "crypto/ecdsa"
    "crypto/elliptic"
    "crypto/rand"
    "crypto/sha256"
    "encoding/json"
    "errors"
    "net/http/httptest"
    "net/url"
    "os"
    "path/filepath"
    "reflect"
    "strconv"
    "strings"
    "testing"
    "time"
)

func guardPolicy()map[string][]string{
    return map[string][]string{"guard":{"guard_usage","guard_status","guard_services","guard_enable_protection","guard_start","guard_operation_status","guard_diagnostics"}}
}

func TestGuardWatchTaskOptIn(t *testing.T){
    const watch="guard/guard_watch_task"
    const requested=scopes+" mcp:discover mcp:invoke"
    original:=guardPolicy()
    seven:=[]string{}
    for _,name:=range original["guard"]{seven=append(seven,"guard/"+name)}
    if len(seven)!=7{t.Fatal("unexpected baseline")}
    eight:=append(append([]string{},seven...),watch)
    enabled:=guardPolicy()
    enabled["guard"]=append(enabled["guard"],"guard_watch_task")
    target:=ApplicationTarget{"tenant","resource"}
    cfg:=Config{StateDir:t.TempDir(),ApplicationTargets:[]ApplicationTarget{target},ResourceSecrets:map[string]string{"resource":testID},
        Clients:map[string]Client{testID:{ClientName:"static",Tenant:"tenant",App:"guard",Audience:"resource",Anonymous:true,MCPPermissions:original}}}
    s:=&Server{cfg:cfg}
    if err:=s.loadRegistry();err!=nil{t.Fatal(err)}
    dynamic,err:=s.CreateApplication("dynamic",target);if err!=nil{t.Fatal(err)}
    if err=s.SetApplicationMCP(dynamic,s.apps.records[dynamic].Revision,[]string{},original);err!=nil{t.Fatal(err)}
    for id,name:=range map[string]string{testID:"static",dynamic:"dynamic"}{
        c,ok:=s.registered(id,name);if !ok{t.Fatal("registration missing")}
        unlisted:=Grant{Issuer:cfg.Origin,Client:id,ClientName:name,Revision:c.revision,Tenant:c.Tenant,App:c.App,Audience:c.Audience,Anonymous:true,Scope:requested}
        old:=unlisted
        access,e:=c.selectTools(&old,eight)
        if e!=nil||!reflect.DeepEqual(access,&MCPAccess{"partial",seven,[]string{watch}})||old.Scope!=requested{t.Fatal("seven-tool compatibility")}
        if !s.permitsGrant(old)||s.permitsGrant(unlisted)||!reflect.DeepEqual(c.grantPermissions(old),original)||c.grantPermissions(unlisted)!=nil{t.Fatal("unapproved access")}
        if e=s.SetApplicationMCP(id,c.editRevision(id),[]string{},enabled);e!=nil{t.Fatal(e)}
        if e=s.loadRegistry();e!=nil{t.Fatal(e)}
        if s.permitsGrant(old)||s.permitsGrant(unlisted){t.Fatal("prior grant survived policy edit")}
        c,ok=s.registered(id,name);if !ok{t.Fatal("registration lost")}
        access,e=c.selectTools(&old,eight)
        if e!=nil||!reflect.DeepEqual(access.Granted,seven)||!reflect.DeepEqual(access.Denied,[]string{watch}){t.Fatal("prior catalog expanded")}
        fresh:=unlisted
        fresh.Revision=c.revision
        access,e=c.selectTools(&fresh,eight)
        if e!=nil||access.Status!="granted"||!reflect.DeepEqual(access.Granted,eight)||!s.permitsGrant(fresh)||!reflect.DeepEqual(c.grantPermissions(fresh),enabled){t.Fatal("fresh authorization")}
        if c.permits(requested+" shell:run")||c.permits(requested+" workspace:read"){t.Fatal("unrelated authority")}
        isolated:=fresh
        isolated.Tools=nil
        access,e=c.selectTools(&isolated,[]string{watch,"builtin/guard_watch_task","other/guard_watch_task","guard/guard_stop"})
        if e!=nil||access.Status!="partial"||!reflect.DeepEqual(access.Granted,[]string{watch})||!reflect.DeepEqual(c.grantPermissions(isolated),map[string][]string{"guard":{"guard_watch_task"}}){t.Fatal("namespace or action escalation")}
        if e=s.SetApplicationMCP(id,c.editRevision(id),[]string{},original);e!=nil{t.Fatal(e)}
        if s.permitsGrant(fresh){t.Fatal("grant survived removal")}
    }
}

func TestManagedMCPRegistry(t *testing.T){
    target:=ApplicationTarget{"tenant","resource"}
    cfg:=Config{StateDir:t.TempDir(),ApplicationTargets:[]ApplicationTarget{target},ResourceSecrets:map[string]string{"resource":testID},
        Clients:map[string]Client{testID:{ClientName:testName,App:"guard",Tenant:"tenant",Audience:"resource",MCPPermissions:guardPolicy()}}}
    cfg.Origin="https://issuer.test"
    s:=&Server{cfg:cfg}
    if err:=s.loadRegistry();err!=nil{t.Fatal(err)}
    id,err:=s.CreateApplication("trial",target);if err!=nil{t.Fatal(err)}
    rev:=s.apps.records[id].Revision
    if s.SetApplicationMCP(testID,"",[]string{},guardPolicy())!=ErrApplication{t.Fatal("static edit without revision")}
    if s.SetApplicationMCP(id,rev,nil,guardPolicy())!=ErrApplication||s.SetApplicationMCP(id,rev,[]string{},nil)!=ErrApplication{t.Fatal("partial replacement")}
    names:=make([]string,49)
    for i:=range names{names[i]="tool_"+strconv.Itoa(i)}
    if !validManagedMCP(nil,map[string][]string{"guard":names[:48]}){t.Fatal("48 tools rejected")}
    for _,bad:=range []map[string][]string{{"Builtin":{"x"}},{"x.y":{"x"}},{"guard":{}},{"guard":{"*"}},{"guard":{"shell_exec"}},{"guard":{"a","a"}},{"guard":names[:48],"other":names[48:]}}{
        if s.SetApplicationMCP(id,rev,[]string{},bad)!=ErrApplication{t.Fatal("accepted invalid tools")}
    }
    for _,bad:=range [][]string{{"mcp:invoke"},{"workspace:read","workspace:read"},{"attachment:read"},{"shell:*"}}{
        if s.SetApplicationMCP(id,rev,bad,guardPolicy())!=ErrApplication{t.Fatal(bad)}
    }
    tools:=guardPolicy()
    builtin:=[]string{"workspace:read"}
    if err=s.SetApplicationMCP(id,rev,builtin,tools);err!=nil{t.Fatal(err)}
    tools["guard"][0]="other"
    builtin[0]="shell:run"
    if s.SetApplicationMCP(id,rev,[]string{},guardPolicy())!=ErrApplication{t.Fatal("stale update")}
    profiles,err:=s.Applications()
    if err!=nil||len(profiles)!=2{t.Fatal(err)}
    for _,p:=range profiles{
        if !reflect.DeepEqual(p.MCP,guardPolicy()){t.Fatal("incorrect extensions")}
        want:=scopes+" mcp:discover mcp:invoke"
        if p.Client==id{want+=" workspace:read"}
        if p.Scope!=want||p.Revision==""||p.Static!=(p.Client==testID){t.Fatal("invalid profile")}
        p.MCP["guard"][0]="other"
    }
    c,_:=s.registered(id,"trial")
    if !reflect.DeepEqual(c.MCPPermissions,guardPolicy())||c.permits("shell:run")||c.permits("workspace:read")||c.permits("mcp:invoke"){t.Fatal("scope escalation")}
    if err=s.SetApplicationMCP(id,c.revision,[]string{"workspace:read"},map[string][]string{});err!=nil{t.Fatal(err)}
    c,_=s.registered(id,"trial")
    if !c.permits("mcp:discover mcp:invoke workspace:read")||c.permits("mcp:discover mcp:invoke"){t.Fatal("builtin only")}
    if err=s.SetApplicationActive(id,false);err!=nil{t.Fatal(err)}
    if err=s.SetApplicationMCP(id,s.apps.records[id].Revision,[]string{},guardPolicy());err!=nil{t.Fatal(err)}
    if _,ok:=s.registered(id,"trial");ok{t.Fatal("editing activated suspended application")}
    record:=s.apps.records[id]
    record.MCPPermissions=map[string][]string{"builtin":{"x"}}
    raw,_:=json.Marshal(map[string]registration{id:record})
    if err=os.WriteFile(filepath.Join(cfg.StateDir,"applications","registry.json"),raw,0600);err!=nil{t.Fatal(err)}
    if s.loadRegistry()!=ErrApplication{t.Fatal("malformed policy restored")}
}

func TestRedisManagedMCPOAuth(t *testing.T){
    for _,scenario:=range []string{"explicit catalog required","negotiated","public gateway cutover","grant replacement","reauthorize"}{
        t.Run(scenario,func(t *testing.T){testMCPOAuth(t,scenario)})
    }
}

func testMCPOAuth(t *testing.T,scenario string){
    socket:=os.Getenv("AGENUX_TEST_REDIS_SOCKET")
    if socket==""{t.Skip("requires disposable Redis")}
    secret,err:=NewCredential();if err!=nil{t.Fatal(err)}
    target:=ApplicationTarget{"tenant","resource"}
    cfg:=Config{KeyID:"test",IndexKey:secret,RedisSocket:socket,PrivateSocket:"/unused",StateDir:t.TempDir(),
        ApplicationTargets:[]ApplicationTarget{target},ResourceSecrets:map[string]string{"resource":secret},
        Clients:map[string]Client{testID:{ClientName:"static",Tenant:"tenant",App:"guard",Audience:"resource",Anonymous:true,MCPPermissions:guardPolicy(),AgentTags:"coding,private"}}}
    cfg.Origin="https://mcp-"+strings.ToLower(secret)+".test"
    if err=os.Chmod(cfg.StateDir,0700);err!=nil{t.Fatal(err)}
    ctx:=context.Background()
    s,err:=New(ctx,cfg);if err!=nil{t.Fatal(err)}
    defer func(){s.Close()}()
    restart:=func(){
        s.Close()
        next,e:=New(ctx,cfg);if e!=nil{t.Fatal(e)}
        s=next
    }
    id,err:=s.CreateApplication(testName,target);if err!=nil{t.Fatal(err)}
    key,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if err!=nil{t.Fatal(err)}
    enc:=rawURL.EncodeToString
    jwk:=map[string]string{"kty":"EC","crv":"P-256","x":enc(key.X.FillBytes(make([]byte,32))),"y":enc(key.Y.FillBytes(make([]byte,32)))}
    pub,_:=json.Marshal(jwk)
    hash:=sha256.Sum256(pub)
    header,_:=json.Marshal(map[string]any{"alg":"ES256","typ":"dpop+jwt","jwk":jwk})
    client,name:=id,testName
    gateway:=cfg.Origin
    request:=func(path string,f url.Values,proof string,status int,out any){
        t.Helper()
        f.Set("client_id",client);f.Set("client_name",name)
        r:=httptest.NewRequest("POST",path,strings.NewReader(f.Encode()))
        r.Header.Set("Content-Type","application/x-www-form-urlencoded")
        if proof!=""{r.Header.Set("DPoP",proof)}
        r.Host=strings.TrimPrefix(gateway,"https://")
        r.Header.Set("Forwarded","proto=https;host="+r.Host)
        r.Header.Set("X-Forwarded-Host",r.Host)
        r.Header.Set("X-Forwarded-Proto","https")
        w:=httptest.NewRecorder()
        s.exchange(w,r)
        if w.Code!=status||out!=nil&&json.Unmarshal(w.Body.Bytes(),out)!=nil{t.Fatal(path,w.Code,status)}
    }
    challenge:=func()string{
        var reply struct{Nonce string}
        request("/oauth/challenge",url.Values{"jkt":{enc(hash[:])}},"",200,&reply)
        if reply.Nonce==""{t.Fatal("missing nonce")}
        return reply.Nonce
    }
    sign:=func(path,nonce string)string{
        t.Helper()
        jti,e:=NewCredential();if e!=nil{t.Fatal(e)}
        payload,_:=json.Marshal(map[string]any{"htm":"POST","htu":gateway+path,"iat":time.Now().Unix(),"jti":jti,"nonce":nonce})
        signed:=enc(header)+"."+enc(payload)
        sum:=sha256.Sum256([]byte(signed))
        x,y,e:=ecdsa.Sign(rand.Reader,key,sum[:]);if e!=nil{t.Fatal(e)}
        return signed+"."+enc(append(x.FillBytes(make([]byte,32)),y.FillBytes(make([]byte,32))...))
    }
    token:=func(nonce string,form url.Values,status int)Tokens{
        t.Helper()
        proof:=sign("/oauth/token",nonce)
        var tokens Tokens
        request("/oauth/token",form,proof,status,&tokens)
        if status==200&&(tokens.Access==""||tokens.Refresh==""){t.Fatal("bad token")}
        return tokens
    }
    exchange:=func(nonce,scope string,status int)Tokens{
        t.Helper()
        tokens:=token(nonce,url.Values{"grant_type":{"anonymous"},"scope":{scope}},status)
        if status==200&&(tokens.Scope!=scope||tokens.MCPAccess!=nil){t.Fatal("chat response")}
        return tokens
    }
    check:=func(tokens Tokens,active,managed bool,tools map[string][]string){
        t.Helper()
        _,_,e:=s.lookup(ctx,Refresh,tokens.Refresh)
        if active&&e!=nil||!active&&!errors.Is(e,denied){t.Fatal("refresh",e)}
        r:=httptest.NewRequest("POST","/oauth/introspect",strings.NewReader(url.Values{"token":{tokens.Access}}.Encode()))
        r.SetBasicAuth("resource",secret)
        r.Header.Set("Content-Type","application/x-www-form-urlencoded")
        w:=httptest.NewRecorder()
        s.Private(w,r)
        var reply struct{Active bool;Issuer string `json:"iss"`;Audience string `json:"aud"`;Scope string;Tags []string `json:"agent_tags"`;Tools *[]string `json:"mcp_tools"`;Managed bool `json:"console_managed"`;MCP map[string][]string `json:"mcp_permissions"`}
        if w.Code!=200||json.Unmarshal(w.Body.Bytes(),&reply)!=nil||reply.Active!=active||reply.Managed!=(active&&managed)||active&&reply.Scope!=tokens.Scope||!reflect.DeepEqual(reply.MCP,tools){t.Fatal("wrong introspection",w.Code,reply)}
        var want *[]string
        if active{want=&[]string{}}
        if active&&tokens.MCPAccess!=nil{want=&tokens.MCPAccess.Granted}
        if !reflect.DeepEqual(reply.Tools,want){t.Fatal("introspection tool binding",reply.Tools,want)}
        if active{
            if reply.Issuer!=cfg.Origin||reply.Audience!="resource"{t.Fatal("issuer or audience changed")}
            tags:=[]string{"coding","private"}
            if managed{tags=[]string{}}
            if !reflect.DeepEqual(reply.Tags,tags){t.Fatal("wrong service access")}
        }
    }
    set:=func(tools map[string][]string){
        if e:=s.SetApplicationMCP(id,s.apps.records[id].Revision,[]string{},tools);e!=nil{t.Fatal(e)}
    }
    const mcp=scopes+" mcp:discover mcp:invoke"
    if scenario=="reauthorize"{
        set(guardPolicy())
        const one=`["guard/guard_usage"]`
        const both=`["guard/guard_usage","guard/guard_status"]`
        initial:=url.Values{"grant_type":{"anonymous"},"scope":{mcp},"mcp_tools":{one}}
        pair:=token(challenge(),initial,200)
        other:=token(challenge(),initial,200)
        binding:=func(p Tokens)Grant{
            t.Helper()
            g,e:=s.lookupGrant(ctx,Refresh,p.Refresh,id,enc(hash[:]))
            if e!=nil{t.Fatal("inactive grant",e)}
            return g
        }
        first,control:=binding(pair),binding(other)
        original:=pair
        pair=token("",url.Values{"grant_type":{"refresh_token"},"refresh_token":{pair.Refresh},"mcp_tools":{one}},200)
        f:=url.Values{"grant_type":{"reauthorize"},"scope":{mcp},"mcp_tools":{both},"refresh_token":{pair.Refresh}}
        token("",f,400)
        f.Set("scope",mcp+" attachment:upload")
        token(challenge(),f,400)
        f.Set("scope",mcp)
        for i,catalog:=range []string{both,both,one,"[]",both}{
            prior:=pair
            f.Set("refresh_token",prior.Refresh)
            f.Set("mcp_tools",catalog)
            nonce:=challenge()
            pair=token(nonce,f,200)
            if i==0{
                token(nonce,f,400)
                token(challenge(),f,409)
                check(original,false,true,nil)
                token("",url.Values{"grant_type":{"refresh_token"},"refresh_token":{prior.Refresh},"mcp_tools":{one}},400)
                request("/oauth/revoke",url.Values{"token":{prior.Refresh}},sign("/oauth/revoke",""),204,nil)
                restart()
            }
            check(prior,false,true,nil)
            g:=binding(pair)
            if g.ID!=first.ID||g.Deadline!=first.Deadline||g.Authorized!=first.Authorized||
                pair.Access==prior.Access||pair.Refresh==prior.Refresh||binding(other).ID!=control.ID{t.Fatal("grant identity or token rotation",i)}
            if pair.MCPAccess==nil||!reflect.DeepEqual(g.Tools,pair.MCPAccess.Granted){t.Fatal("incorrect binding",i)}
            expected:=map[string][]string{"guard":{"guard_usage"}}
            if catalog==both{expected["guard"]=append(expected["guard"],"guard_status")}
            if catalog=="[]"{expected=nil}
            check(pair,true,true,expected)
            page,e:=s.QueryGrants(ctx,GrantQuery{Device:enc(hash[:]),Filter:"active"},"0")
            if e!=nil||page.Matched!=2||page.Stats==nil||page.Stats.Total!=2||page.Stats.Active!=2{t.Fatal("grant count changed",i,e)}
        }
        // Ordinary renewal must still rotate within the new reference and preserve its ceiling.
        next:=token("",url.Values{"grant_type":{"refresh_token"},"refresh_token":{pair.Refresh},"mcp_tools":{one}},200)
        if binding(next).ID!=first.ID{t.Fatal("ordinary renewal changed ID")}
        check(next,true,true,map[string][]string{"guard":{"guard_usage"}})
        request("/oauth/revoke",url.Values{"token":{next.Refresh}},sign("/oauth/revoke",""),204,nil)
        f.Set("refresh_token",next.Refresh)
        token(challenge(),f,410)
        check(other,true,true,map[string][]string{"guard":{"guard_usage"}})
        return
    }
    if scenario=="grant replacement"{
        set(guardPolicy())
        const catalog=`["guard/guard_usage"]`
        permissions:=map[string][]string{"guard":{"guard_usage"}}
        fresh:=func()Tokens{
            return token(challenge(),url.Values{"grant_type":{"anonymous"},"scope":{mcp},"mcp_tools":{catalog}},200)
        }
        renew:=func(pair Tokens)Tokens{
            t.Helper()
            next:=token("",url.Values{"grant_type":{"refresh_token"},"refresh_token":{pair.Refresh},
                "mcp_tools":{`["guard/guard_usage","guard/guard_status"]`}},200)
            if next.MCPAccess==nil||next.MCPAccess.Status!="partial"||next.Scope!=mcp{t.Fatal("refresh exceeded original grant")}
            check(next,true,true,permissions)
            return next
        }
        revoke:=func(value string){
            request("/oauth/revoke",url.Values{"token":{value}},sign("/oauth/revoke",""),204,nil)
        }
        grantID:=func(pair Tokens)string{
            t.Helper()
            g,err:=s.lookupGrant(ctx,Access,pair.Access,id,enc(hash[:]))
            if err!=nil||g.ID==""{t.Fatal("missing active grant",err)}
            return g.ID
        }
        active:=func(total int,ids ...string){
            t.Helper()
            result,e:=s.QueryGrants(ctx,GrantQuery{Device:enc(hash[:]),Filter:"active"},"0")
            if e!=nil||result.Matched!=len(ids)||len(result.Items)!=len(ids)||result.Stats==nil||
                result.Stats.Active!=len(ids)||result.Stats.Total!=total||result.Stats.ActiveDevices!=1{t.Fatal("wrong grant counts",e)}
            want:=map[string]bool{}
            for _,v:=range ids{want[v]=true}
            for _,row:=range result.Items{
                if !want[row.ID]||row.Status!="active"{t.Fatal("unexpected active grant")}
                delete(want,row.ID)
            }
        }
        first:=fresh()
        original:=grantID(first)
        rotated:=renew(first)
        active(1,original)
        replacement:=fresh()
        current:=grantID(replacement)
        active(2,original,current)
        revoke(rotated.Refresh)
        revoke(rotated.Refresh)
        check(first,false,true,nil)
        check(rotated,false,true,nil)
        check(replacement,true,true,permissions)
        active(2,current)

        // The other partition has the same device, application and tool catalog.
        other:=fresh()
        separate:=grantID(other)
        abandoned:=fresh()
        revoke(abandoned.Access)
        check(abandoned,false,true,nil)
        active(4,current,separate)
        next:=fresh()
        revoke(replacement.Refresh)
        restart()
        check(replacement,false,true,nil)
        check(next,true,true,permissions)
        renew(other)
        active(5,grantID(next),separate)
        return
    }
    if scenario=="public gateway cutover"{
        pair:=exchange(challenge(),scopes,200)
        prefix:=s.prefix
        cfg.AIServiceURL="https://gateway.test:8443"
        restart()
        if s.prefix!=prefix{t.Fatal("gateway changed Redis namespace")}
        check(pair,true,true,nil)
        refresh:=url.Values{"grant_type":{"refresh_token"},"refresh_token":{pair.Refresh}}
        revoke:=url.Values{"token":{pair.Access}}
        for _,gateway=range []string{cfg.Origin,"https://spoof.test"}{
            token("",refresh,400)
            request("/oauth/revoke",revoke,sign("/oauth/revoke",""),400,nil)
            check(pair,true,true,nil)
        }
        gateway=cfg.AIServiceURL
        rotated:=token("",refresh,200)
        check(rotated,true,true,nil)
        revoke.Set("token",rotated.Refresh)
        request("/oauth/revoke",revoke,sign("/oauth/revoke",""),204,nil)
        check(rotated,false,true,nil)
        return
    }
    if scenario=="negotiated"{
        for _,managed:=range []bool{true,false}{
            if !managed{client,name=testID,"static"}
            c,ok:=s.registered(client,name);if !ok{t.Fatal("client")}
            firstNonce:=challenge()
            for _,field:=range []string{"agent_id","agent_ids","agent_tag","agent_tags","AgentTags","tags"}{
                token(firstNonce,url.Values{"grant_type":{"anonymous"},field:{`["pi-fast"]`}},400)
            }
            old:=exchange(firstNonce,scopes,200)
            for _,field:=range []string{"agent_id","agent_ids","agent_tag","agent_tags","AgentTags","tags"}{
                token("",url.Values{"grant_type":{"refresh_token"},"refresh_token":{old.Refresh},field:{`["pi-fast"]`}},400)
            }
            check(token("",url.Values{"grant_type":{"refresh_token"},"refresh_token":{old.Refresh}},200),true,managed,nil)
            if e:=s.SetApplicationMCP(client,c.editRevision(client),[]string{"app:inspect"},guardPolicy());e!=nil{t.Fatal(e)}
            check(old,false,managed,nil)
            restart()
            nonce:=challenge()
            form:=url.Values{"grant_type":{"anonymous"},"scope":{mcp+" app:inspect app:snapshot"},"mcp_tools":{`["guard/guard_usage","builtin/app_wait","builtin/app_snapshot","guard/other"]`}}
            pair:=token(nonce,form,200)
            expected:=&MCPAccess{"partial",[]string{"guard/guard_usage","builtin/app_wait"},[]string{"builtin/app_snapshot","guard/other"}}
            if pair.Scope!=mcp+" app:inspect"||!reflect.DeepEqual(pair.MCPAccess,expected){t.Fatal("partial",pair.MCPAccess,pair.Scope)}
            check(pair,true,managed,map[string][]string{"guard":{"guard_usage"}})
            restart()
            refresh:=url.Values{"grant_type":{"refresh_token"},"refresh_token":{pair.Refresh},"mcp_tools":{`["guard/guard_services","builtin/app_wait","builtin/app_inspect"]`}}
            refresh.Set("scope",mcp+" app:inspect attachment:upload")
            token("",refresh,400)
            refresh.Set("scope",mcp+" app:inspect app:snapshot")
            narrowed:=token("",refresh,200)
            refresh.Del("scope")
            expected=&MCPAccess{"partial",[]string{"builtin/app_wait"},[]string{"guard/guard_services","builtin/app_inspect"}}
            if narrowed.Scope!=mcp+" app:inspect"||!reflect.DeepEqual(narrowed.MCPAccess,expected){t.Fatal("refresh expanded",narrowed.MCPAccess)}
            check(narrowed,true,managed,nil)
            refresh.Set("refresh_token",narrowed.Refresh)
            refresh.Del("mcp_tools")
            token("",refresh,400)
            check(narrowed,true,managed,nil)
            refresh.Set("mcp_tools",`["guard/guard_usage","builtin/app_inspect"]`)
            chat:=token("",refresh,200)
            if chat.Scope!=scopes||!reflect.DeepEqual(chat.MCPAccess,&MCPAccess{"denied",[]string{},[]string{"guard/guard_usage","builtin/app_inspect"}}){t.Fatal("chat fallback")}
            check(chat,true,managed,nil)
            form.Set("mcp_tools",`["guard/guard_status"]`)
            full:=token(challenge(),form,200)
            if full.Scope!=mcp||!reflect.DeepEqual(full.MCPAccess,&MCPAccess{"granted",[]string{"guard/guard_status"},[]string{}}){t.Fatal("full grant")}
            check(full,true,managed,map[string][]string{"guard":{"guard_status"}})
            form.Set("scope",mcp+" attachment:upload")
            token(challenge(),form,400)
            form.Set("scope",mcp+" shell:run")
            form.Set("mcp_tools",`["builtin/shell_exec"]`)
            none:=token(challenge(),form,200)
            if none.Scope!=scopes||none.MCPAccess.Status!="denied"{t.Fatal("denied fallback")}
            check(none,true,managed,nil)
        }
        return
    }
    chat:=exchange(challenge(),scopes,200)
    old:=challenge()
    set(guardPolicy())
    check(chat,false,true,nil)
    form:=url.Values{"grant_type":{"anonymous"},"scope":{mcp},"mcp_tools":{`["guard/guard_usage","guard/guard_status"]`}}
    token(old,form,400)
    for _,managed:=range []bool{true,false}{
        if !managed{client,name=testID,"static"}
        nonce:=challenge()
        exchange(nonce,mcp,400)
        exchange(nonce,mcp+" workspace:read",400)
        token(nonce,url.Values{"grant_type":{"anonymous"},"mcp_tools":{`["guard/guard_usage"]`}},400)
        token(nonce,url.Values{"grant_type":{"anonymous"},"scope":{scopes+" mcp:invoke"},"mcp_tools":{`["guard/guard_usage"]`}},400)
        pair:=token(nonce,form,200)
        if pair.Scope!=mcp||pair.MCPAccess==nil||pair.MCPAccess.Status!="granted"{t.Fatal("decision missing")}
        restart()
        check(pair,true,managed,map[string][]string{"guard":{"guard_usage","guard_status"}})
        refresh:=url.Values{"grant_type":{"refresh_token"},"refresh_token":{pair.Refresh}}
        token("",refresh,400)
        refresh.Set("mcp_tools","[]")
        reduced:=token("",refresh,200)
        if reduced.Scope!=scopes||!reflect.DeepEqual(reduced.MCPAccess,&MCPAccess{"denied",[]string{},[]string{}}){t.Fatal("empty decision")}
        check(reduced,true,managed,nil)
        refresh.Set("refresh_token",reduced.Refresh)
        refresh.Set("mcp_tools",form.Get("mcp_tools"))
        again:=token("",refresh,200)
        if again.Scope!=scopes||again.MCPAccess.Status!="denied"{t.Fatal("recovered removed tools")}
        if managed{
            set(map[string][]string{"guard":{"guard_status"}})
            restart()
            check(pair,false,true,nil)
            limited:=token(challenge(),form,200)
            check(limited,true,true,map[string][]string{"guard":{"guard_status"}})
            set(map[string][]string{})
            check(limited,false,true,nil)
            set(guardPolicy())
            check(pair,false,true,nil)
        }
    }
}
