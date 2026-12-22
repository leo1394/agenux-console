package consumerauth

import "testing"

func TestSharedMCPGrantLimits(t *testing.T){
    base:=scopes+" mcp:discover mcp:invoke"
    c:=Client{}
    if c.permits(base)||!c.permits(scopes){t.Fatal("MCP must be opt in")}
    c.MCPPermissions=map[string][]string{"guard":{"guard_status"}}
    if !c.validMCP()||!c.permits(base)||c.permits(base+" shell:run"){t.Fatal("extension scope")}
    c.MCPScopes=[]string{"workspace:read"}
    if !c.permits(base+" workspace:read")||c.permits(base+" workspace:write")||c.permits(base+" workspace:read workspace:read"){t.Fatal("workspace scope")}
    c.MCPPermissions["builtin"]=[]string{"shell_exec"}
    if c.validMCP(){t.Fatal("reserved namespace")}
}

func TestHostUIScopes(t *testing.T){
    const base=scopes+" mcp:discover mcp:invoke"
    ui:=[]string{"app:inspect","app:execute","app:snapshot"}
    for _,managed:=range []bool{false,true}{
        c:=Client{managed:managed,MCPPermissions:guardPolicy()}
        if !c.permits(base){t.Fatal("Guard scope rejected")}
        for _,v:=range ui{
            if c.permits(base+" "+v){t.Fatal("implicit UI permission",v)}
        }
        for _,v:=range ui{
            c.MCPScopes=[]string{v}
            if !c.validMCP()||!c.permits(base+" "+v)||!c.permits(base){t.Fatal("independent grant",v)}
            if c.permits(base+" "+v+" "+v)||c.permits("mcp:invoke "+v)||c.permits("mcp:discover "+v){t.Fatal("invalid grant",v)}
            for _,other:=range []string{"app:inspect","app:execute","app:snapshot","app:wait","app:*","workspace:read","shell:run"}{
                if v!=other&&c.permits(base+" "+other){t.Fatal(v,"granted",other)}
            }
        }
        c.MCPPermissions=nil
        if !c.permits(base+" app:snapshot"){t.Fatal("UI without extensions")}
    }
    for _,name:=range []string{"app_inspect","app_wait","app_execute","app_snapshot"}{
        c:=Client{MCPPermissions:map[string][]string{"guard":{name}}}
        if c.validMCP()||validManagedMCP(nil,c.MCPPermissions){t.Fatal("extension impersonation",name)}
    }
    for _,bad:=range [][]string{{"app:inspect","app:inspect"},{"app:wait"},{"app:*"},{"app_execute"}}{
        if validManagedMCP(bad,nil){t.Fatal("bad registration",bad)}
    }
    c:=Client{ClientName:testName,Anonymous:true,Attachments:true,MCPPermissions:guardPolicy(),
        MCPScopes:[]string{"workspace:read","workspace:write","workspace:delete","shell:run","app:inspect","app:execute","app:snapshot"}}
    s:=&Server{cfg:Config{Clients:map[string]Client{testID:c}}}
    s.cfg.Origin="https://issuer.test"
    profiles,err:=s.Applications()
    const full=base+" workspace:read workspace:write workspace:delete shell:run app:inspect app:execute app:snapshot attachment:upload attachment:read attachment:delete"
    if err!=nil||len(profiles)!=1||profiles[0].Scope!=full||len(profiles[0].MCP["guard"])!=7||!c.validMCP()||!c.permits(full){t.Fatal("full profile cannot be requested")}
}
