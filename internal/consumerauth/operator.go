package consumerauth

import (
    "context"
    "encoding/json"
    "errors"
    "strconv"
    "time"

    "github.com/redis/go-redis/v9"
)

const OperatorIdleTimeout=time.Hour

var ErrOperatorLimit=errors.New("too many operator sessions")
var ErrOperatorSession=errors.New("inactive operator session")

type OperatorSession struct{
    ID string `json:"id"`
    Device string `json:"device"`
    Started int64 `json:"started"`
    Remaining int64 `json:"remaining_ms"`
    Current bool `json:"current"`
}

// Each live key has its own idle deadline. The hash is a bounded index, not
// authority to restore an expired session. Never store the cookie value.
var operatorScript=redis.NewScript(`
local index=KEYS[1]
local prefix=KEYS[2]
local op,id,target=ARGV[1],ARGV[2],ARGV[3]
local function remove(key)
  redis.call('DEL',prefix..key)
  redis.call('HDEL',index,key)
end
local function live(key)
  local ttl=redis.call('PTTL',prefix..key)
  if ttl<=0 then remove(key) end
  return ttl
end
if op=='open' then
  for _,key in ipairs(redis.call('HKEYS',index)) do live(key) end
  if redis.call('HLEN',index)>=32 then return {'limit'} end
  redis.call('SET',prefix..id,'1','PX',ARGV[5])
  redis.call('HSET',index,id,ARGV[4])
  redis.call('PEXPIRE',index,ARGV[5])
end
local ttl=live(id)
if ttl<=0 or redis.call('HEXISTS',index,id)==0 then return {'invalid'} end
if op=='touch' then
  redis.call('PEXPIRE',prefix..id,ARGV[5])
  redis.call('PEXPIRE',index,ARGV[5])
  ttl=ARGV[5]
elseif op=='close' then
  remove(target)
elseif op=='all' then
  for _,key in ipairs(redis.call('HKEYS',index)) do remove(key) end
elseif op=='list' then
  local result={'list'}
  for _,key in ipairs(redis.call('HKEYS',index)) do
    local left=live(key)
    if left>0 then
      table.insert(result,redis.call('HGET',index,key))
      table.insert(result,tostring(left))
    end
  end
  return result
end
return {'ok',tostring(ttl)}
`)

func(s *Server)operator(ctx context.Context,account,token,op,target,record string)([]OperatorSession,error){
    if err:=s.checkGeneration(ctx);err!=nil{return nil,err}
    prefix:="agx:console:session:"+digest(s.cfg.Origin,s.generation,account)+":"
    id:=digest("operator",token)
    if op=="close"&&target==""{target=id}
    rows,err:=operatorScript.Run(ctx,s.db,[]string{prefix+"index",prefix+"live:"},op,id,target,record,OperatorIdleTimeout.Milliseconds()).StringSlice()
    if err!=nil{return nil,err}
    if err=s.checkGeneration(ctx);err!=nil{return nil,err}
    if len(rows)==0{return nil,ErrOperatorSession}
    switch rows[0]{
    case "invalid":return nil,ErrOperatorSession
    case "limit":return nil,ErrOperatorLimit
    case "ok":
        if len(rows)!=2{return nil,ErrOperatorSession}
        ttl,e:=strconv.ParseInt(rows[1],10,64)
        if e!=nil||ttl<=0{return nil,ErrOperatorSession}
        return []OperatorSession{{ID:id,Remaining:ttl,Current:true}},nil
    case "list":
        if len(rows)%2==0{return nil,ErrOperatorSession}
        items:=make([]OperatorSession,0,len(rows)/2)
        for i:=1;i<len(rows);i+=2{
            var item OperatorSession
            if err=json.Unmarshal([]byte(rows[i]),&item);err!=nil{return nil,err}
            item.Remaining,err=strconv.ParseInt(rows[i+1],10,64)
            if err!=nil{return nil,err}
            item.Current=item.ID==id
            items=append(items,item)
        }
        return items,nil
    }
    return nil,ErrOperatorSession
}

func(s *Server)OpenOperator(ctx context.Context,account,device string)(string,error){
    token,err:=NewCredential()
    if err!=nil{return "",err}
    record,err:=json.Marshal(OperatorSession{ID:digest("operator",token),Device:device,Started:time.Now().Unix()})
    if err!=nil{return "",err}
    if _,err=s.operator(ctx,account,token,"open","",string(record));err!=nil{return "",err}
    return token,nil
}

// A passive check never renews the session. Only explicit activity may
// move the deadline, atomically with checking the live key and its index.
func(s *Server)CheckOperator(ctx context.Context,account,token string,activity bool)(OperatorSession,error){
    op:="check"
    if activity{op="touch"}
    rows,err:=s.operator(ctx,account,token,op,"","")
    if err!=nil{return OperatorSession{},err}
    return rows[0],nil
}

func(s *Server)ListOperators(ctx context.Context,account,token string)([]OperatorSession,error){
    return s.operator(ctx,account,token,"list","","")
}

func(s *Server)CloseOperator(ctx context.Context,account,token,target string,all bool)error{
    op:="close"
    if all{op="all"}
    _,err:=s.operator(ctx,account,token,op,target,"")
    return err
}
