package admin

import (
    auth "agenux-console/internal/consumerauth"
    "bytes"
    "context"
    "encoding/json"
    "net/http"
    "net/http/httptest"
    "os"
    "path/filepath"
    "strings"
    "testing"
    "time"
)

func TestRemoteConsumers(t *testing.T){
    socket:=os.Getenv("AGENUX_TEST_REDIS_SOCKET")
    if socket==""{t.Skip("requires disposable Redis")}
    dir:=t.TempDir()
    if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
    key,_:=auth.NewCredential()
    cfg:=auth.Config{KeyID:"v1",IndexKey:key,RedisSocket:socket,StateDir:dir,PrivateSocket:dir+"/auth",
        AdminListen:"127.0.0.1:19463",AdminKeyHash:KeyHash(key),ConsumerURL:"https://console.test",
        ApplicationTargets:[]auth.ApplicationTarget{{Tenant:"guard",Audience:"api"}},ResourceSecrets:map[string]string{"api":key,"other":key}}
    cfg.Origin="https://nodes-"+strings.ToLower(key)+".test"
    var s *auth.Server
    var c *console
    restart:=func(){
        if s!=nil{s.Close()}
        var err error
        s,err=auth.New(context.Background(),cfg)
        if err!=nil{t.Fatal(err)}
        c=&console{address:cfg.AdminListen,source:s}
    }
    restart()
    defer func(){s.Close()}()
    type profile struct{
        Node string `json:"node_id"`
        Secret,Origin,Issuer,Audience string
        Tenants []string `json:"console_tenants"`
    }
    post:=func(path,body string,p profile)*httptest.ResponseRecorder{
        req:=httptest.NewRequest("POST","/nodes/v1/"+path,strings.NewReader(body))
        req.Host=c.address
        req.Header.Set("Content-Type","application/json")
        if p.Secret!=""{req.SetBasicAuth(p.Audience,p.Secret)}
        if strings.Contains(path,"/"){req.Header.Set("Content-Type","application/x-www-form-urlencoded")}
        w:=httptest.NewRecorder()
        c.ServeHTTP(w,req)
        return w
    }
    bind:=func(name string)profile{
        t.Helper()
        item,code,err:=cfg.Nodes().Invite(name,"api");if err!=nil{t.Fatal(err)}
        body:=`{"code":"`+code+`"}`
        responses:=make(chan *httptest.ResponseRecorder,6)
        for i:=0;i<6;i++{go func(){responses<-post("bind",body,profile{})}()}
        winners:=0
        var p profile
        for i:=0;i<6;i++{
            w:=<-responses
            if w.Code==401{continue}
            if w.Code!=200||json.Unmarshal(w.Body.Bytes(),&p)!=nil||w.Header().Get("Cache-Control")!="no-store"{t.Fatal("invalid bind",w.Code)}
            winners++
        }
        if winners!=1||p.Node!=item.ID||p.Audience!="api"||p.Issuer!=cfg.Origin||p.Origin!=cfg.Origin||len(p.Secret)!=43||p.Secret==key||len(p.Tenants)!=1||p.Tenants[0]!="guard"{t.Fatal("bad profile or replay")}
        data,err:=os.ReadFile(filepath.Join(dir,"consumers.json"))
        if err!=nil||bytes.Contains(data,[]byte(code))||bytes.Contains(data,[]byte(p.Secret)){t.Fatal("plaintext or missing node registry")}
        return p
    }
    t.Run("operator controls",func(t *testing.T){
        c.path=filepath.Join(dir,"console-admin.json")
        operator:=&account{Username:"operator",Secret:make([]byte,20)}
        c.account=operator
        token,err:=s.OpenOperator(context.Background(),operator.scope(),"browser")
        if err!=nil{t.Fatal(err)}
        input:=map[string]string{"action":"invite","name":"remote","audience":"api"}
        manage:=func(cookie string,want int)[]byte{
            t.Helper()
            data,_:=json.Marshal(input)
            req:=httptest.NewRequest("POST","http://"+c.address+"/api/nodes",bytes.NewReader(data))
            req.Header.Set("Origin","http://"+c.address)
            req.Header.Set("Content-Type","application/json")
            if cookie!=""{req.AddCookie(&http.Cookie{Name:cookieName,Value:cookie})}
            w:=httptest.NewRecorder()
            c.ServeHTTP(w,req)
            if w.Code!=want{t.Fatal(w.Code,want)}
            return w.Body.Bytes()
        }
        manage("",401)
        manage(token,403)
        step:=time.Now().Unix()/30
        input["code"]=totp(operator.Secret,step)
        var result struct{Node auth.Node;Code string}
        if json.Unmarshal(manage(token,200),&result)!=nil||result.Node.Name!="remote"||len(result.Code)!=43{t.Fatal("invalid invite")}
        input=map[string]string{"action":"remove","id":result.Node.ID,"code":input["code"]}
        manage(token,403)
        input["code"]=totp(operator.Secret,step+1)
        manage(token,204)
        if _,err:=cfg.Nodes().Bind(result.Code);err!=auth.ErrInvite{t.Fatal("cancellation failed")}
    })
    a,b:=bind("alpha"),bind("beta")
    if a.Secret==b.Secret{t.Fatal("shared node credentials")}
    restart()
    status:=func(p profile,slots int)int{
        pool:=agentPool{NodeID:p.Node,Issuer:cfg.Origin,Audience:"api",Agents:[]agentReport{{ID:"same",NodeID:"spoof",Node:"spoof",AgentType:"codex",InstanceID:"main",Status:&agentStatus{Instance:"test",Mode:"multiplexed",Slots:slots,Free:1}}}}
        raw,_:=json.Marshal(pool)
        return post("report",string(raw),p).Code
    }
    if status(a,2)!=200||status(b,4)!=200||status(a,0)!=400{t.Fatal("node status")}
    forged:=a;forged.Node=b.Node
    if status(forged,2)!=400{t.Fatal("node substitution")}
    check:=func(count int){
        w:=httptest.NewRecorder()
        c.agents(w,httptest.NewRequest("POST","/api/agents",strings.NewReader(`{"Grants":[]}`)))
        var reply struct{Agents []agentReport;Nodes []nodeView}
        if w.Code!=200||json.Unmarshal(w.Body.Bytes(),&reply)!=nil||len(reply.Nodes)!=count||len(reply.Agents)!=count||strings.Contains(w.Body.String(),a.Secret){t.Fatal("wrong aggregate",w.Code)}
        if count==2&&(reply.Agents[0].ID==reply.Agents[1].ID||reply.Nodes[1].Slots!=4){t.Fatal("agent collision")}
        for i,agent:=range reply.Agents{
            n:=reply.Nodes[i]
            if agent.NodeID!=n.ID||agent.Node!=n.Name||agent.ID!=n.ID+"/same"{t.Fatal("incorrect replica owner")}
        }
    }
    check(2)
    t.Run("local and network reports for one Router",func(t *testing.T){
        for _,test:=range []struct{id,audience string;want int}{
            {a.Node,"api",2},{b.Node,"api",2},{"","api",3},{a.Node,"other",3},
        }{
            local:=agentPool{NodeID:test.id,Audience:test.audience,Issuer:cfg.Origin,Agents:[]agentReport{{ID:"same",AgentType:"codex",InstanceID:"main"}}}
            rows,err:=c.mergeNodes(context.Background(),&local,nil)
            if err!=nil||len(rows)!=2||len(local.Agents)!=test.want{t.Fatal("incorrect local deduplication",err)}
            if test.want==2&&(local.Agents[0].Status.Slots+local.Agents[1].Status.Slots!=6){t.Fatal("duplicate capacity")}
        }
    })
    bad:=a;bad.Audience="other"
    if post("oauth/introspect","token=invalid",bad).Code!=401||post("oauth/introspect","token=invalid",profile{Secret:key,Audience:"api"}).Code!=401{t.Fatal("wrong audience or local secret accepted")}
    if post("oauth/introspect","token=invalid",a).Code!=200{t.Fatal("private endpoint unavailable")}
    entries,err:=cfg.Nodes().List()
    if err!=nil{t.Fatal(err)}
    keyA:=entries[0].ReportKey()
    old:=c.reports.samples[keyA]
    old.seen=time.Now().Add(-time.Minute)
    c.reports.samples[keyA]=old
    var pool agentPool
    rows,err:=c.mergeNodes(context.Background(),&pool,nil)
    if err!=nil||rows[0].Online||pool.Agents[0].Status!=nil||!rows[1].Online{t.Fatal("stale node counted")}
    if err=cfg.Nodes().Remove(a.Node);err!=nil{t.Fatal(err)}
    if status(a,1)!=401||post("oauth/introspect","token=invalid",a).Code!=401||status(b,3)!=200{t.Fatal("revocation isolation")}
    check(1)
    t.Run("refresh without replacing node",func(t *testing.T){
        ctl:=func(action string,p profile,secret string,want int)[]byte{
            t.Helper()
            data,_:=json.Marshal(map[string]string{"node_id":p.Node,"secret":secret})
            w:=post(action,string(data),p)
            if w.Code!=want{t.Fatalf("%s got %d want %d",action,w.Code,want)}
            if w.Header().Get("Cache-Control")!="no-store"||strings.Contains(w.Body.String(),"secret")||strings.Contains(w.Body.String(),p.Secret){t.Fatal("credential disclosure")}
            return w.Body.Bytes()
        }
        inspect:=func(p profile,pending bool,slots int){
            t.Helper()
            var info struct{
                profile
                Name string
                Pending,Online bool
                Ready,Slots int
                Seen int64 `json:"seen_ms"`
                Server int64 `json:"server_ms"`
            }
            if json.Unmarshal(ctl("status",p,"",200),&info)!=nil||info.Node!=p.Node||info.Name!="beta"||info.Audience!="api"||
                info.Issuer!=cfg.Origin||len(info.Tenants)!=1||info.Pending!=pending||info.Slots!=slots||info.Online!=(slots!=0)||
                info.Server<=0||info.Seen>info.Server||slots!=0&&(info.Ready!=1||info.Seen==0){t.Fatal("wrong binding status")}
        }
        inspect(b,false,3)
        forged:=b;forged.Node=a.Node
        ctl("unbind",forged,"",401)
        ctl("refresh",b,"malformed",400)
        ctl("refresh",b,b.Secret,409)
        next:=b;next.Secret,_=auth.NewCredential()
        other,_:=auth.NewCredential()
        ctl("refresh",b,next.Secret,200)
        ctl("refresh",b,next.Secret,200)
        ctl("refresh",b,other,409)
        ctl("unbind",b,"",409)
        ctl("unbind",next,"",409)
        ctl("commit",b,"",409)
        ctl("cancel",b,other,409)
        ctl("cancel",next,next.Secret,409)
        inspect(next,true,0)
        if status(next,2)!=200{t.Fatal("candidate report rejected")}
        inspect(next,true,2)
        inspect(b,false,3)
        check(1)
        ctl("cancel",b,next.Secret,204)
        ctl("cancel",b,next.Secret,204)
        ctl("status",next,"",401)
        inspect(b,false,3)
        for round:=1;round<=5;round++{
            next.Secret,_=auth.NewCredential()
            ctl("refresh",b,next.Secret,200)
            if round==1{restart()}
            inspect(next,true,0)
            if status(next,round)!=200{t.Fatal("new router report rejected")}
            inspect(next,true,round)
            ctl("commit",next,"",204)
            ctl("commit",next,"",204)
            ctl("status",b,"",401)
            if status(b,2)!=401||post("oauth/introspect","token=invalid",b).Code!=401{t.Fatal("superseded credential accepted")}
            inspect(next,false,round)
            check(1)
            b=next
        }
        restart()
        inspect(b,false,0)
        ctl("unbind",b,"",204)
        ctl("status",b,"",401)
        check(0)
    })
    item,code,e:=cfg.Nodes().Invite("cancel","api")
    if e!=nil||cfg.Nodes().Remove(item.ID)!=nil||post("bind",`{"code":"`+code+`"}`,profile{}).Code!=401{t.Fatal("cancelled invite")}
    if post("bind",`{}`,profile{}).Code!=401||post("api/status","",b).Code!=404{t.Fatal("invalid endpoint")}
    req:=httptest.NewRequest(http.MethodPost,"/nodes/v1/bind",nil)
    req.Host=c.address;req.Header.Set("Origin","http://"+c.address)
    w:=httptest.NewRecorder();c.ServeHTTP(w,req)
    if w.Code!=403{t.Fatal("browser origin accepted")}
}
