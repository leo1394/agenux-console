package consumerauth

import (
    "encoding/json"
    "reflect"
    "strconv"
    "strings"
    "testing"
)

func TestMCPToolInput(t *testing.T){
    for _,bad:=range []string{"","null","{}","[null]",`[{"name":"app_wait"}]`,`["app_wait"]`,`["a/b/c"]`,`["guard/*"]`,`["/name"]`,`["a/b","a/b"]`,`["a/b"][]`,`["x/`+strings.Repeat("n",65)+`"]`}{
        if _,err:=parseTools(bad);err==nil{t.Fatal("accepted invalid input",bad)}
    }
    names:=[]string{}
    for i:=0;i<=49;i++{
        raw,_:=json.Marshal(names)
        got,err:=parseTools(string(raw))
        if i<=48&&(err!=nil||!reflect.DeepEqual(got,names))||i==49&&err==nil{t.Fatal("tool limit",i)}
        names=append(names,"guard/tool_"+strconv.Itoa(i))
    }
}

func TestMCPPartialDecision(t *testing.T){
    const base=scopes+" mcp:discover mcp:invoke"
    const requested=base+" app:inspect app:execute app:snapshot shell:run"
    for _,managed:=range []bool{false,true}{
        c:=Client{managed:managed,MCPScopes:[]string{"app:inspect","app:snapshot"},MCPPermissions:guardPolicy()}
        tools:=[]string{"guard/guard_usage","builtin/app_wait","builtin/app_execute","guard/app_snapshot","builtin/guard_usage","other/guard_status","builtin/shell_exec","builtin/unknown"}
        g:=Grant{Scope:requested}
        a,err:=c.selectTools(&g,tools)
        if err!=nil||a.Status!="partial"||!reflect.DeepEqual(a.Granted,tools[:2])||!reflect.DeepEqual(a.Denied,tools[2:])||g.Scope!=base+" app:inspect"{t.Fatal("incorrect subset",g.Scope,a,err)}
        if !reflect.DeepEqual(c.grantPermissions(g),map[string][]string{"guard":{"guard_usage"}}){t.Fatal("registration leaked")}
        a,err=c.selectTools(&g,[]string{"builtin/app_inspect","guard/guard_status","builtin/app_wait"})
        if err!=nil||a.Status!="partial"||!reflect.DeepEqual(a.Granted,[]string{"builtin/app_wait"})||len(a.Denied)!=2||c.grantPermissions(g)!=nil{t.Fatal("expanded on refresh",a,err)}
        a,err=c.selectTools(&g,[]string{"guard/guard_usage"})
        if err!=nil||a.Status!="denied"||a.Granted==nil||len(a.Granted)!=0||g.Scope!=scopes{t.Fatal("removed tool recovered")}
        for _,v:=range []string{"attachment:read","bad","mcp:invoke","shell:run"}{
            invalid:=Grant{Scope:requested+" "+v}
            if _,err=c.selectTools(&invalid,tools);err==nil{t.Fatal("invalid scope",v)}
        }
        for _,want:=range [][]string{{},{"builtin/app_wait"},{"guard/guard_usage"}}{
            chat:=Grant{Scope:scopes}
            a,err=c.selectTools(&chat,want)
            if err!=nil||chat.Scope!=scopes||a.Status!="denied"||a.Granted==nil||!reflect.DeepEqual(a.Denied,want){t.Fatal("chat escalation",a)}
        }
    }
    for name,scope:=range map[string]string{
        "app_wait":"app:inspect","app_inspect":"app:inspect","app_snapshot":"app:snapshot","app_execute":"app:execute",
        "workspace_list":"workspace:read","workspace_search":"workspace:read","workspace_read":"workspace:read",
        "workspace_create":"workspace:write","workspace_apply_patch":"workspace:write","workspace_delete":"workspace:delete",
        "task_run":"shell:run","task_status":"shell:run","task_cancel":"shell:run","shell_exec":"shell:run",
    }{
        c:=Client{MCPScopes:[]string{scope}}
        g:=Grant{Scope:base+" "+scope}
        a,err:=c.selectTools(&g,[]string{"builtin/"+name})
        if err!=nil||a.Status!="granted"||len(a.Granted)!=1||a.Denied==nil||len(a.Denied)!=0||g.Scope!=base+" "+scope{t.Fatal(name,a,err)}
    }
}

func TestStaticMCPOverride(t *testing.T){
    original:=Client{ClientName:testName,Tenant:"tenant",App:"guard",Audience:"api",Redirect:"guard:/cb",Anonymous:true,Attachments:true,AllowedSubjects:[]string{"user"},MCPPermissions:guardPolicy()}
    cfg:=Config{StateDir:t.TempDir(),Clients:map[string]Client{testID:original}}
    cfg.Origin="https://issuer.test"
    s:=&Server{cfg:cfg}
    restart:=func(){
        s=&Server{cfg:cfg}
        if err:=s.loadRegistry();err!=nil{t.Fatal(err)}
    }
    profile:=func()ApplicationProfile{
        ps,err:=s.Applications()
        if err!=nil||len(ps)!=1||!ps[0].Static||ps[0].Revision==""{t.Fatal("static profile",err)}
        return ps[0]
    }
    restart()
    before:=profile()
    if err:=s.SetApplicationMCP(testID,before.Revision,[]string{"app:inspect"},guardPolicy());err!=nil{t.Fatal(err)}
    if s.SetApplicationMCP(testID,before.Revision,[]string{},map[string][]string{})!=ErrApplication{t.Fatal("concurrent overwrite")}
    restart()
    got,ok:=s.registered(testID,testName)
    if !ok||got.revision==""||!reflect.DeepEqual(got.MCPScopes,[]string{"app:inspect"}){t.Fatal("override lost")}
    got.revision=""
    got.MCPScopes=nil
    if !reflect.DeepEqual(got,original){t.Fatal("changed static identity or non-tool policy")}
    if err:=s.SetApplicationActive(testID,false);err!=nil{t.Fatal(err)}
    if err:=s.SetApplicationMCP(testID,profile().Revision,[]string{},map[string][]string{});err!=nil{t.Fatal(err)}
    restart()
    if !profile().Suspended||len(profile().MCP)!=0||strings.Contains(profile().Scope,"mcp:"){t.Fatal("cleared policy restored")}
    if err:=s.SetApplicationActive(testID,true);err!=nil{t.Fatal(err)}
    restart()
    got,ok=s.registered(testID,testName)
    if !ok||got.permits(scopes+" mcp:discover mcp:invoke")||!got.permits(scopes+" attachment:upload attachment:read"){t.Fatal("activation lost override")}
    original.App="other"
    cfg.Clients[testID]=original
    if s.loadRegistry()!=ErrApplication{t.Fatal("override followed reassigned ID")}
}

func TestBuiltinToolExceptions(t *testing.T){
    target:=ApplicationTarget{"t","api"}
    cfg:=Config{StateDir:t.TempDir(),ApplicationTargets:[]ApplicationTarget{target},ResourceSecrets:map[string]string{"api":testID}}
    cfg.Origin="https://issuer.test"
    s:=&Server{cfg:cfg}
    if err:=s.loadRegistry();err!=nil{t.Fatal(err)}
    id,err:=s.CreateApplication("example",target);if err!=nil{t.Fatal(err)}
    rev:=s.apps.records[id].Revision
    scopes:=[]string{"app:inspect"}
    for _,disabled:=range [][]string{{"app_wait"},{"builtin/other"},{"guard/guard_status"},{"builtin/app_execute"},{"builtin/app_wait","builtin/app_wait"},{"builtin/app_wait","builtin/app_inspect"}}{
        if s.SetApplicationMCPPolicy(id,rev,scopes,guardPolicy(),disabled)!=ErrApplication{t.Fatal("accepted exception",disabled)}
    }
    if err=s.SetApplicationMCPPolicy(id,rev,scopes,guardPolicy(),[]string{"builtin/app_wait"});err!=nil{t.Fatal(err)}
    if err=s.loadRegistry();err!=nil{t.Fatal(err)}
    c,_:=s.registered(id,"example")
    if s.SetApplicationMCP(id,c.revision,scopes,guardPolicy())!=ErrApplication{t.Fatal("old form removed restriction")}
    g:=Grant{Scope:"chat:send mcp:discover mcp:invoke app:inspect"}
    decision,err:=c.selectTools(&g,[]string{"builtin/app_wait","builtin/app_inspect"})
    if err!=nil||decision.Status!="partial"||!reflect.DeepEqual(decision.Granted,[]string{"builtin/app_inspect"}){t.Fatal("shared scope bypass")}
    if err=s.SetApplicationMCPPolicy(id,c.revision,scopes,guardPolicy(),[]string{});err!=nil{t.Fatal(err)}
    enabled,_:=s.registered(id,"example")
    if enabled.revision==c.revision||len(enabled.disabledTools)!=0{t.Fatal("restriction not cleared")}
}

func TestNegotiatedStaticGrantRechecksExtension(t *testing.T){
    c:=Client{ClientName:testName,App:"a",Tenant:"t",Audience:"api",MCPPermissions:guardPolicy()}
    s:=&Server{cfg:Config{Clients:map[string]Client{testID:c}}}
    s.cfg.Origin="https://issuer.test"
    g:=Grant{Client:testID,ClientName:testName,App:"a",Tenant:"t",Audience:"api",Issuer:s.cfg.Origin,Scope:scopes+" mcp:discover mcp:invoke"}
    if _,err:=c.selectTools(&g,[]string{"guard/guard_status"});err!=nil||!s.permitsGrant(g){t.Fatal("grant rejected")}
    c.MCPPermissions["guard"]=[]string{"guard_usage"}
    if s.permitsGrant(g){t.Fatal("removed tool still granted")}
}
