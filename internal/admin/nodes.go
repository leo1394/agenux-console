package admin

import (
    auth "agenux-console/internal/consumerauth"
    "context"
    "errors"
    "log"
    "net/http"
    "slices"
    "strings"
    "sync"
    "time"
)

type nodeView struct{
    auth.Node
    Seen int64
    Online bool
    Agents,Slots,Free int
}

type nodeSample struct{
    pool agentPool
    seen time.Time
    requested []string
}

type nodeReports struct{
    sync.Mutex
    samples map[auth.NodeKey]nodeSample
    queries map[string][]string
    expires time.Time
}

func(p agentPool)capacity()(int,int){
    ready,slots:=0,0
    for _,a:=range p.Agents{
        if a.Status!=nil{ready++;slots+=a.Status.Slots}
    }
    return ready,slots
}

func(c *console)manageNodes(w http.ResponseWriter,r *http.Request){
    registry:=c.source.Nodes()
    if registry.URL()==""{w.WriteHeader(404);return}
    var input struct{Action,Name,Audience,ID,Code string}
    if !decode(r,&input){w.WriteHeader(400);return}
    var item auth.Node
    var invite string
    status,err:=c.changeApplication(input.Code,func()error{
        switch input.Action{
        case "invite":
            var e error
            item,invite,e=registry.Invite(input.Name,input.Audience)
            return e
        case "remove":
            return registry.Remove(input.ID)
        default:return auth.ErrNode
        }
    })
    if status!=0{w.WriteHeader(status);return}
    if errors.Is(err,auth.ErrNameTaken){w.WriteHeader(409);return}
    if errors.Is(err,auth.ErrNode){w.WriteHeader(400);return}
    if err!=nil{w.WriteHeader(503);return}
    if input.Action=="invite"{
        reply(w,200,map[string]any{"Node":item,"Code":invite})
    }else{
        c.reports.forget(input.ID)
        w.WriteHeader(204)
    }
}

// Machine endpoints share only the private loopback listener with the UI.
// Browser credentials, cookies and cross-origin requests are never accepted.
func(c *console)consumer(w http.ResponseWriter,r *http.Request){
    registry:=c.source.Nodes()
    if registry.URL()==""||r.Method!="POST"{w.WriteHeader(404);return}
    if r.Header.Get("Origin")!=""||r.Header.Get("Cookie")!=""{w.WriteHeader(403);return}
    switch r.URL.Path{
    case "/nodes/v1/bind":
        r.Body=http.MaxBytesReader(w,r.Body,2048)
        var input struct{Code string}
        if r.Header.Get("Content-Type")!="application/json"||!decode(r,&input){w.WriteHeader(400);return}
        profile,err:=registry.Bind(input.Code)
        if errors.Is(err,auth.ErrInvite){w.WriteHeader(401);return}
        if err!=nil{w.WriteHeader(503);return}
        reply(w,200,profile)
    case "/nodes/v1/status","/nodes/v1/refresh","/nodes/v1/commit","/nodes/v1/cancel","/nodes/v1/unbind":
        c.controlNode(w,r,strings.TrimPrefix(r.URL.Path,"/nodes/v1/"))
    case "/nodes/v1/report","/nodes/v1/oauth/introspect","/nodes/v1/internal/v1/authorize","/nodes/v1/internal/v1/authorization-events":
        c.source.NodeRequest(w,r,func(n auth.Node){
            r.Body=http.MaxBytesReader(w,r.Body,1<<20)
            var pool agentPool
            if r.Header.Get("Content-Type")!="application/json"||!decode(r,&pool)||validatePool(pool)!=nil||
                pool.NodeID!=n.ID||pool.Audience!=n.Audience||!c.source.AcceptsAgentPool(pool.Issuer,n.Audience){w.WriteHeader(400);return}
            c.reports.Lock()
            if c.reports.samples==nil{c.reports.samples=map[auth.NodeKey]nodeSample{}}
            now:=time.Now()
            prev:=c.reports.samples[n.ReportKey()]
            ready,slots:=pool.capacity()
            oldReady,oldSlots:=prev.pool.capacity()
            if now.Sub(prev.seen)>=35*time.Second||ready!=oldReady||slots!=oldSlots||len(prev.pool.Agents)!=len(pool.Agents){
                log.Printf("event=node-online node=%s agents=%d ready=%d slots=%d",n.ID,len(pool.Agents),ready,slots)
            }
            for _,a:=range pool.Agents{
                if a.Status!=nil{
                    a.Status.Used=slices.DeleteFunc(a.Status.Used,func(ref string)bool{return !slices.Contains(prev.requested,ref)})
                }
            }
            if !now.Before(c.reports.expires){c.reports.queries=nil}
            refs:=c.reports.queries[n.Audience]
            if refs==nil{refs=[]string{}}
            c.reports.samples[n.ReportKey()]=nodeSample{pool,now,refs}
            c.reports.Unlock()
            reply(w,200,map[string]any{"Refs":refs})
        })
    default:w.WriteHeader(404)
    }
}

func(r *nodeReports)forget(id string){
    r.Lock()
    defer r.Unlock()
    for key:=range r.samples{if key.ID==id{delete(r.samples,key)}}
}

func(c *console)controlNode(w http.ResponseWriter,r *http.Request,action string){
    r.Body=http.MaxBytesReader(w,r.Body,2048)
    var input struct{
        ID string `json:"node_id"`
        Secret string `json:"secret"`
    }
    if r.Header.Get("Content-Type")!="application/json"||!decode(r,&input){w.WriteHeader(400);return}
    status,err:=c.source.Nodes().Control(r,action,input.ID,input.Secret)
    switch err{
    case nil:
    case auth.ErrNodeAuth:w.WriteHeader(401);return
    case auth.ErrRotation:w.WriteHeader(409);return
    case auth.ErrNode:w.WriteHeader(400);return
    default:w.WriteHeader(503);return
    }
    if action=="unbind"{c.reports.forget(input.ID)}
    if action=="cancel"||action=="commit"||action=="refresh"{
        c.reports.Lock()
        if nodes,e:=c.source.Nodes().List();e==nil{c.reports.prune(nodes)}
        c.reports.Unlock()
    }
    if action!="status"&&action!="refresh"{w.WriteHeader(204);return}
    c.reports.Lock()
    sample,ok:=c.reports.samples[status.ReportKey()]
    c.reports.Unlock()
    now:=time.Now()
    response:=struct{
        auth.NodeStatus
        Server int64 `json:"server_ms"`
        Seen int64 `json:"seen_ms"`
        Online bool `json:"online"`
        Ready int `json:"ready"`
        Slots int `json:"slots"`
        Tasks int `json:"tasks"`
    }{NodeStatus:status,Server:now.UnixMilli()}
    if ok{
        response.Seen=sample.seen.UnixMilli()
        response.Online=now.Sub(sample.seen)<35*time.Second
        if response.Online{
            response.Ready,response.Slots=sample.pool.capacity()
            for _,a:=range sample.pool.Agents{
                if a.Status!=nil{response.Tasks+=a.Status.Pending}
            }
        }
    }
    reply(w,200,response)
}

// Called with the report lock held, using a fresh registry snapshot so a
// concurrent confirmation cannot discard a newer Router's first heartbeat.
func(r *nodeReports)prune(nodes []auth.Node){
    live:=map[auth.NodeKey]bool{}
    for _,n:=range nodes{
        live[n.ReportKey()]=true
        if key:=n.PendingKey();key.ID!=""{live[key]=true}
    }
    for key:=range r.samples{if !live[key]{delete(r.samples,key)}}
}

func(c *console)mergeNodes(ctx context.Context,pool *agentPool,ids map[string]string)([]nodeView,error){
    queries,err:=c.source.GrantAudiences(ctx,ids)
    if err!=nil{return nil,err}
    c.reports.Lock()
    defer c.reports.Unlock()
    nodes,err:=c.source.Nodes().List()
    if err!=nil{return nil,err}
    rows:=make([]nodeView,0,len(nodes))
    if len(ids)>0{c.reports.queries=queries;c.reports.expires=time.Now().Add(45*time.Second)}
    c.reports.prune(nodes)
    // Prefer the bound Router's authenticated reports when it also exposes
    // the legacy socket. Replica names and runtime IDs can repeat on hosts.
    if pool.NodeID!=""{
        for _,n:=range nodes{
            if n.Bound!=0&&n.ID==pool.NodeID&&n.Audience==pool.Audience&&c.source.AcceptsAgentPool(pool.Issuer,n.Audience){
                pool.Agents=[]agentReport{}
                break
            }
        }
    }
    for _,n:=range nodes{
        row:=nodeView{Node:n}
        sample,ok:=c.reports.samples[n.ReportKey()]
        if ok&&n.Bound>0{
            row.Seen=sample.seen.Unix()
            row.Online=time.Since(sample.seen)<35*time.Second
            for _,agent:=range sample.pool.Agents{
                row.Agents++
                agent.ID=n.ID+"/"+agent.ID
                agent.NodeID,agent.Node,agent.Audience=n.ID,n.Name,n.Audience
                if !row.Online{agent.Status=nil}
                if agent.Status!=nil{
                    status:=*agent.Status
                    row.Slots+=status.Slots
                    row.Free+=status.Free
                    status.Used=nil
                    for _,ref:=range agent.Status.Used{
                        if id,found:=ids[ref];found&&slices.Contains(queries[n.Audience],ref){status.Used=append(status.Used,id)}
                    }
                    agent.Status=&status
                }
                pool.Agents=append(pool.Agents,agent)
            }
        }
        rows=append(rows,row)
    }
    return rows,nil
}
