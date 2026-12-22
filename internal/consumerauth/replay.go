package consumerauth

import (
    "context"
    "crypto/sha256"
    "errors"
    "path/filepath"
    "strings"

    security "agenux-console/internal/consumersecurity"
    "time"

    "github.com/redis/go-redis/v9"
)

// RedisReplayStore is owned by Console for both OAuth and resource requests.
type RedisReplayStore struct { Client *redis.Client }

func(s RedisReplayStore) Reserve(ctx context.Context, thumbprint,jti string,ttl time.Duration)(bool,error){
    if s.Client==nil || len(thumbprint)!=43 || jti=="" || len(jti)>256 || ttl<=0 {return false,errors.New("invalid proof reservation")}
    digest:=sha256.Sum256([]byte(jti))
    key:="agenux:consumer:proof:"+thumbprint+":"+rawURL.EncodeToString(digest[:])
    return s.Client.SetNX(ctx,key,"1",ttl).Result()
}

func (s Config) Redis() (*redis.Client,error) {
    if !security.HTTPS(s.Origin) || strings.HasSuffix(s.Origin,"/") || !filepath.IsAbs(s.RedisSocket){return nil,errors.New("expected HTTPS origin and local Redis socket")}
    client:=redis.NewClient(&redis.Options{Network:"unix",Addr:s.RedisSocket,Username:s.RedisUser,Password:s.RedisPassword,MaxRetries:-1,ContextTimeoutEnabled:true,ReadTimeout:time.Second,WriteTimeout:time.Second})
    ctx,cancel:=context.WithTimeout(context.Background(),2*time.Second)
    defer cancel()
    if err:=client.Ping(ctx).Err();err!=nil{client.Close();return nil,err}
    return client,nil
}
