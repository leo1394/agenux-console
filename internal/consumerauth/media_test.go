package consumerauth

import "testing"

func TestMediaScopeOptIn(t *testing.T){
    text:=Client{Anonymous:true}
    media:=Client{Anonymous:true,Attachments:true}
    if !text.permits(scopes)||!media.permits(scopes){t.Fatal("default scope")}
    for _,scope:=range []string{"attachment:read","attachment:upload","attachment:delete"}{
        if text.permits(scopes+" "+scope)||!media.permits(scopes+" "+scope){t.Fatal(scope)}
    }
    for _,scope:=range []string{"","native","attachment:admin","attachment:read attachment:read"}{
        if media.permits(scope){t.Fatal("unexpected scope",scope)}
    }
}

func TestAttachmentScopeAllowlist(t *testing.T){
    c:=Client{ClientName:testName,Anonymous:true,AttachmentScopes:[]string{"attachment:upload","attachment:read"},MCPPermissions:guardPolicy()}
    base:=scopes+" mcp:discover mcp:invoke"
    combined:=base+" attachment:upload attachment:read"
    if !c.validAttachments()||!c.permits(combined)||!c.permits(base)||c.permits(combined+" attachment:delete")||c.permits("attachment:delete"){t.Fatal("Guard attachment permissions")}
    s:=&Server{cfg:Config{Clients:map[string]Client{testID:c}}}
    s.cfg.Origin="https://issuer.test"
    apps,err:=s.Applications()
    if err!=nil||len(apps)!=1||apps[0].Scope!=combined||len(apps[0].MCP["guard"])!=7{t.Fatal("exported policy")}
    g:=Grant{Issuer:s.cfg.Origin,Client:testID,ClientName:testName,Anonymous:true,Scope:combined,Tools:[]string{"guard/guard_usage"}}
    if !s.permitsGrant(g){t.Fatal("combined grant denied")}
    g.Scope+=" attachment:delete"
    if s.permitsGrant(g){t.Fatal("prior delete grant accepted")}
    for _,bad:=range []Client{
        {Attachments:true,AttachmentScopes:[]string{"attachment:read"}},
        {AttachmentScopes:[]string{"attachment:upload"}},
        {AttachmentScopes:[]string{"attachment:read","attachment:read"}},
        {AttachmentScopes:[]string{"attachment:*"}},
        {AttachmentScopes:[]string{"shell:run"}},
    }{
        if bad.validAttachments(){t.Fatal("invalid allowlist accepted")}
    }
}
