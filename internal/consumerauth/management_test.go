package consumerauth

import (
    "context"
    "encoding/json"
    "errors"
    "net/http/httptest"
    "os"
    "strings"
    "testing"
    "time"
)

func TestPublicProfile(t *testing.T){
    s:=&Server{cfg:Config{Clients:map[string]Client{testID:{ClientName:testName,Anonymous:true,Audience:"support",Redirect:"guard:/callback",AllowedSubjects:[]string{"hidden-user"}}},IndexKey:"hidden-key",ResourceSecrets:map[string]string{"support":"hidden-secret"}}}
    s.cfg.Origin="https://ai.example.org:9443"
    list,err:=s.Applications()
    if err!=nil||len(list)!=1||list[0].Scope!=scopes||list[0].URL!=s.cfg.Origin||list[0].Client!=testID||list[0].ClientName!=testName||list[0].Redirect!=""{t.Fatal("Guard configuration")}
    s.cfg.AIServiceURL="https://gateway.example.org:8443"
    s.login=&loginProvider{}
    list,err=s.Applications()
    if err!=nil||list[0].PKCE!="S256"||list[0].Redirect!="guard:/callback"{t.Fatal("login configuration")}
    raw,_:=json.Marshal(list)
    var decoded []ApplicationProfile
    if json.Unmarshal(raw,&decoded)!=nil||len(decoded)!=1||decoded[0].URL!=s.cfg.AIServiceURL||strings.Contains(string(raw),s.cfg.Origin){t.Fatal("wrong public gateway")}
    s.cfg.AIServiceURL=""
    if strings.Contains(string(raw),"token_type"){t.Fatal("default proof exported")}
    if strings.Contains(string(raw),"hidden"){t.Fatal("exported server-only values")}
    for _,url:=range []string{"http://issuer.test","https://issuer.test/path","https://issuer.test?key=secret","https://user:pass@issuer.test","https://issuer.test:0"}{
        s.cfg.Origin=url
        if _,err=s.Applications();err==nil{t.Fatal("not a gateway origin")}
    }
}

func TestPublicServiceURLValidation(t *testing.T){
    for _,value:=range []string{"https://ai.example.org","https://127.0.0.1:65535","https://[::1]:443"}{
        if err:=validateOrigin(value);err!=nil{t.Fatal(value,err)}
    }
    for _,value:=range []string{" ","http://ai.test","HTTPS://ai.test","https://AI.test","https://ai.test/","https://ai.test/path","https://ai.test?","https://ai.test#","https://user:pass@ai.test","https://ai.test:","https://ai.test:0","https://ai.test:65536","https://ai.test:12:34","https://ai.test.","https://[invalid]","https://::1","https://ai..test","https://ai\u00a0.test","https://ai%2ftest","https://ai.test\\path"}{
        cfg:=Config{AIServiceURL:value}
        cfg.Origin="https://issuer.test"
        if _,err:=New(context.Background(),cfg);err==nil||!strings.Contains(err.Error(),"AIServiceURL")||strings.Contains(err.Error(),"pass"){t.Fatal("expected startup URL rejection",value,err)}
    }
}

func TestGrantStatsAcrossPages(t *testing.T){
    a:=GrantSummary{ID:"a",Device:"shared",Status:"grant"}
    b:=GrantSummary{ID:"b",Device:"other",Status:"active"}
    pages:=map[uint64][]GrantSummary{
        0:{a,b},
        9:{},
        2:{a,b,{ID:"c",Device:"shared",Status:"active"},{ID:"d",Device:"old",Status:"disabled"},{ID:"e",Status:"invalid"},{ID:"f",Status:"invalid"}},
    }
    scan:=func(ctx context.Context,cursor uint64)([]GrantSummary,uint64,error){
        return pages[cursor],map[uint64]uint64{0:9,9:2}[cursor],nil
    }
    first,next,stats,err:=summarizeGrants(context.Background(),scan)
    if err!=nil||next!=9||len(first)!=2||first[0]!=a||first[1]!=b{t.Fatal("changed first page")}
    if stats.ActiveDevices!=2||stats.PartialDevices!=1||stats.HistoryDevices!=3||stats.Active!=2||stats.Total!=6{t.Fatal("incorrect full counts",stats)}
    if len(stats.Multiple)!=1||stats.Multiple["shared"]!=(DeviceCounts{Active:1,Total:2}){t.Fatal("incorrect cross-page counts")}
    failed:=errors.New("later page failed")
    _,_,stats,err=summarizeGrants(context.Background(),func(ctx context.Context,cursor uint64)([]GrantSummary,uint64,error){
        if cursor==9{return nil,0,failed}
        return scan(ctx,cursor)
    })
    if !errors.Is(err,failed)||stats!=nil{t.Fatal("partial statistics returned")}
}

func TestRedisOperatorRestrictions(t *testing.T){
    socket:=os.Getenv("AGENUX_TEST_REDIS_SOCKET")
    if socket==""{t.Skip("requires disposable Redis")}
    ctx:=context.Background()
    key,err:=NewCredential();if err!=nil{t.Fatal(err)}
    cfg:=Config{KeyID:"test",IndexKey:key,RedisSocket:socket,StateDir:t.TempDir(),PrivateSocket:"/tmp/unused",
        Clients:map[string]Client{testID:{ClientName:testName,Tenant:"t",App:"a",Anonymous:true,Audience:"support"}},ResourceSecrets:map[string]string{"support":key}}
    cfg.Origin="https://admin-"+strings.ToLower(key)+".test"
    if err=os.Chmod(cfg.StateDir,0700);err!=nil{t.Fatal(err)}
    s,err:=New(ctx,cfg);if err!=nil{t.Fatal(err)}
    defer s.Close()
    for _,path:=range []string{"/api/login","/api/applications","/api/grants","/api/restrict","/console.js"}{
        w:=httptest.NewRecorder();s.Handler().ServeHTTP(w,httptest.NewRequest("POST",path,nil))
        if w.Code!=404{t.Fatal("admin route on public listener",path,w.Code)}
    }
    issueGrant:=func(subject,device string)(Grant,Tokens){
        id,e:=NewCredential();if e!=nil{t.Fatal(e)}
        g:=Grant{Issuer:cfg.Origin,Client:testID,ClientName:testName,Tenant:"t",App:"a",Subject:subject,Audience:"support",Scope:scopes,ID:id,Anonymous:true,Deadline:time.Now().Unix()+3600,Confirmation:map[string]string{"jkt":device}}
        pair,e:=s.issue(ctx,g,"");if e!=nil{t.Fatal(e)}
        return g,pair
    }
    a,pair:=issueGrant("alice","first")
    b,sameDevice:=issueGrant("alice","first")
    c,otherDevice:=issueGrant("alice","second")
    _,otherUser:=issueGrant("bob","third")
    scan:=func()map[string]string{
        result:=map[string]string{}
        var cursor uint64
        for{
            rows,after,e:=s.Grants(ctx,cursor);if e!=nil{t.Fatal(e)}
            raw,_:=json.Marshal(rows)
            for _,secret:=range []string{pair.Access,pair.Refresh,key}{if strings.Contains(string(raw),secret){t.Fatal("token exported")}}
            for _,row:=range rows{result[row.ID]=row.Status}
            if after==0{return result}
            cursor=after
        }
    }
    if found:=scan();len(found)!=4||found[a.ID]!="active"{t.Fatal("list active grants")}
    check:=func(p Tokens,active bool){
        for kind,token:=range map[TokenKind]string{Access:p.Access,Refresh:p.Refresh}{
            _,_,e:=s.lookup(ctx,kind,token)
            if (e==nil)!=active||e!=nil&&!errors.Is(e,denied){t.Fatal("unexpected authorization",kind,e)}
        }
    }
    if err=s.Restrict(ctx,a.ID,"grant");err!=nil{t.Fatal(err)}
    _,_,stats,err:=s.GrantPage(ctx,0)
    if err!=nil||stats.Total!=4||stats.Active!=3||stats.ActiveDevices!=3||stats.PartialDevices!=1||stats.HistoryDevices!=0{t.Fatal("mixed device totals",err)}
    check(pair,false);check(sameDevice,true)
    if err=s.Restrict(ctx,b.ID,"device");err!=nil{t.Fatal(err)}
    check(sameDevice,false);check(otherDevice,true)
    if err=s.Restrict(ctx,c.ID,"subject");err!=nil{t.Fatal(err)}
    check(otherDevice,false);check(otherUser,true)
    statuses:=scan()
    _,_,stats,err=s.GrantPage(ctx,0)
    if err!=nil||stats.Active!=1||stats.ActiveDevices!=1||stats.HistoryDevices!=2||stats.PartialDevices!=0{t.Fatal("stats after restrictions",err)}
    if statuses[a.ID]!="grant"||statuses[b.ID]!="device"||statuses[c.ID]!="subject"{t.Fatal("incorrect restrictions")}
    if err=s.Restrict(ctx,key,"grant");!errors.Is(err,ErrMissingGrant){t.Fatal("accepted absent grant")}
    s.generation="changed"
    if _,_,err=s.Grants(ctx,0);!errors.Is(err,unavailableGeneration){t.Fatal("listed stale records")}
    if err=s.Restrict(ctx,b.ID,"grant");!errors.Is(err,unavailableGeneration){t.Fatal("accepted stale record")}
}

func TestSingleGatewayExport(t *testing.T){
    p:=ApplicationProfile{URL:"https://ai.example.org",Client:testID,ClientName:testName}
    raw,err:=json.Marshal(p)
    var got ApplicationProfile
    if err!=nil||json.Unmarshal(raw,&got)!=nil||got.URL!=p.URL||got.Client!=testID||got.ClientName!=testName||
        strings.Count(string(raw),p.URL)!=1||strings.Contains(string(raw),"resource_origin")||strings.Contains(string(raw),"issuer"){t.Fatal("invalid export")}
    for _,bad:=range []ApplicationProfile{
        {URL:p.URL,Client:testName},{URL:p.URL,Client:testID},{URL:p.URL,ClientName:testName},
        {URL:p.URL,Client:testID,ClientName:"Guard"},{Client:testID,ClientName:testName},
    }{
        data,_:=json.Marshal(bad)
        if json.Unmarshal(data,&got)==nil{t.Fatal("accepted incomplete application")}
    }
}
