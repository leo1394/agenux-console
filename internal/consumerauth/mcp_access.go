package consumerauth

import (
    "encoding/json"
    "slices"
    "strings"
)

type MCPAccess struct {
    Status string `json:"status"`
    Granted []string `json:"granted"`
    Denied []string `json:"denied"`
}

var builtinScopes=map[string][]string{
    "workspace:read":{"workspace_list","workspace_search","workspace_read"},
    "workspace:write":{"workspace_create","workspace_apply_patch"},
    "workspace:delete":{"workspace_delete"},
    "shell:run":{"task_run","task_status","task_cancel","shell_exec"},
    "app:inspect":{"app_inspect","app_wait"},
    "app:execute":{"app_execute"},
    "app:snapshot":{"app_snapshot"},
}

func builtinScope(name string)string{
    for scope,names:=range builtinScopes{if slices.Contains(names,name){return scope}}
    return ""
}

func validDisabled(scopes,disabled []string)bool{
    count:=map[string]int{}
    for i,key:=range disabled{
        name,ok:=strings.CutPrefix(key,"builtin/")
        scope:=builtinScope(name)
        if !ok||scope==""||!slices.Contains(scopes,scope)||slices.Index(disabled,key)!=i{return false}
        count[scope]++
        if count[scope]==len(builtinScopes[scope]){return false}
    }
    return true
}

func toolScope(scope string)bool{
    return scope=="mcp:discover"||scope=="mcp:invoke"||builtinScopes[scope]!=nil
}

func parseTools(raw string)([]string,error){
    var tools []string
    if json.Unmarshal([]byte(raw),&tools)!=nil||tools==nil||len(tools)>48{return nil,denied}
    for i,key:=range tools{
        server,name,ok:=strings.Cut(key,"/")
        if !ok||!mcpName.MatchString(server)||!mcpName.MatchString(name)||slices.Index(tools,key)!=i{return nil,denied}
    }
    return tools,nil
}

func(c Client)allowsTool(key string,requested map[string]bool)bool{
    server,name,_:=strings.Cut(key,"/")
    required:=builtinScope(name)
    if server=="builtin"{return !slices.Contains(c.disabledTools,key)&&required!=""&&requested[required]&&slices.Contains(c.MCPScopes,required)}
    return required==""&&!strings.EqualFold(server,"builtin")&&slices.Contains(c.MCPPermissions[server],name)
}

// On refresh both g.Scope and g.Tools come from the existing grant family.
// Keep the exact tool ceiling even for siblings sharing one built-in scope.
func(c Client)selectTools(g *Grant,tools []string)(*MCPAccess,error){
    if tools==nil||g.ID!=""&&g.Tools==nil{return nil,denied}
    fields:=strings.Fields(g.Scope)
    requested:=map[string]bool{}
    for _,v:=range fields{
        if requested[v]{return nil,denied}
        requested[v]=true
    }
    access:=&MCPAccess{Status:"denied",Granted:[]string{},Denied:[]string{}}
    used:=map[string]bool{}
    for _,key:=range tools{
        if requested["mcp:discover"]&&requested["mcp:invoke"]&&(g.Tools==nil||slices.Contains(g.Tools,key))&&c.allowsTool(key,requested){
            access.Granted=append(access.Granted,key)
            _,name,_:=strings.Cut(key,"/")
            if scope:=builtinScope(name);scope!=""{used[scope]=true}
        }else{
            access.Denied=append(access.Denied,key)
        }
    }
    if len(access.Granted)>0{
        access.Status="granted"
        if len(access.Denied)>0{access.Status="partial"}
        used["mcp:discover"],used["mcp:invoke"]=true,true
    }
    actual:=fields[:0]
    for _,v:=range fields{
        if toolScope(v)&&!used[v]{continue}
        actual=append(actual,v)
    }
    // Unknown, duplicate and unauthorized non-tool scopes remain hard errors.
    scope:=strings.Join(actual," ")
    if !c.permits(scope){return nil,denied}
    g.Scope=scope
    g.Tools=access.Granted
    return access,nil
}

// Recheck persisted tool identities as well as scopes. A static issuer file
// can change across restarts without an operator revision change.
func(c Client)permitsTools(g Grant)bool{
    requested:=map[string]bool{}
    for _,v:=range strings.Fields(g.Scope){requested[v]=true}
    if len(g.Tools)==0{return !hasToolScope(g.Scope)}
    if !requested["mcp:discover"]||!requested["mcp:invoke"]||len(g.Tools)>48{return false}
    used:=map[string]bool{}
    for i,key:=range g.Tools{
        if slices.Index(g.Tools,key)!=i||!c.allowsTool(key,requested){return false}
        _,name,_:=strings.Cut(key,"/")
        if scope:=builtinScope(name);scope!=""{used[scope]=true}
    }
    for v:=range requested{if builtinScopes[v]!=nil&&!used[v]{return false}}
    return true
}

func hasToolScope(scope string)bool{
    return slices.ContainsFunc(strings.Fields(scope),toolScope)
}

func(c Client)grantPermissions(g Grant)map[string][]string{
    if !slices.Contains(strings.Fields(g.Scope),"mcp:invoke"){return nil}
    var out map[string][]string
    for _,key:=range g.Tools{
        server,name,_:=strings.Cut(key,"/")
        if server=="builtin"||!slices.Contains(c.MCPPermissions[server],name){continue}
        if out==nil{out=map[string][]string{}}
        out[server]=append(out[server],name)
    }
    return out
}
