package store

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Redis is a minimal RESP2 client (stdlib only).
type Redis struct {
	addr, user, pass, db string
	tls                  *tls.Config
	idle                 chan *conn
}

type conn struct {
	c net.Conn
	r *bufio.Reader
}

type replyError string

func (e replyError) Error() string { return "redis: " + string(e) }

// NewRedis accepts redis://[user:pass@]host:port[/db] or rediss:// for TLS.
func NewRedis(raw string) (*Redis, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "redis" && u.Scheme != "rediss" {
		return nil, errors.New("REDIS_URL must start with redis:// or rediss://")
	}
	r := &Redis{addr: u.Host, db: strings.Trim(u.Path, "/"), idle: make(chan *conn, 16)}
	if u.Scheme == "rediss" {
		r.tls = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: u.Hostname()}
	}
	if u.User != nil {
		r.user = u.User.Username()
		r.pass, _ = u.User.Password()
	}
	return r, nil
}

func (r *Redis) dial(ctx context.Context) (*conn, error) {
	d := &net.Dialer{Timeout: 2 * time.Second}
	var nc net.Conn
	var err error
	if r.tls != nil {
		nc, err = (&tls.Dialer{NetDialer: d, Config: r.tls}).DialContext(ctx, "tcp", r.addr)
	} else {
		nc, err = d.DialContext(ctx, "tcp", r.addr)
	}
	if err != nil {
		return nil, err
	}
	c := &conn{nc, bufio.NewReader(nc)}
	nc.SetDeadline(time.Now().Add(2 * time.Second))
	if r.pass != "" {
		args := []string{"AUTH", r.pass}
		if r.user != "" {
			args = []string{"AUTH", r.user, r.pass}
		}
		if _, err := c.do(args...); err != nil {
			nc.Close()
			return nil, err
		}
	}
	if r.db != "" {
		if _, err := c.do("SELECT", r.db); err != nil {
			nc.Close()
			return nil, err
		}
	}
	return c, nil
}

func (c *conn) do(args ...string) (any, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	if _, err := io.WriteString(c.c, b.String()); err != nil {
		return nil, err
	}
	return c.read()
}

// read returns string, int64 or nil (missing).
func (c *conn) read() (any, error) {
	line, err := c.r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimSuffix(line, "\r\n")
	if line == "" {
		return nil, errors.New("redis: empty reply")
	}
	switch line[0] {
	case '+':
		return line[1:], nil
	case '-':
		return nil, replyError(line[1:])
	case ':':
		return strconv.ParseInt(line[1:], 10, 64)
	case '$':
		n, err := strconv.Atoi(line[1:])
		if err != nil || n < 0 {
			return nil, err
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(c.r, buf); err != nil {
			return nil, err
		}
		return string(buf[:n]), nil
	}
	return nil, fmt.Errorf("redis: unsupported reply %q", line)
}

func (r *Redis) do(ctx context.Context, args ...string) (any, error) {
	var c *conn
	select {
	case c = <-r.idle:
	default:
		var err error
		if c, err = r.dial(ctx); err != nil {
			return nil, err
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	c.c.SetDeadline(deadline)
	v, err := c.do(args...)
	var re replyError
	if err != nil && !errors.As(err, &re) {
		c.c.Close()
		return nil, err
	}
	select {
	case r.idle <- c:
	default:
		c.c.Close()
	}
	return v, err
}

func (r *Redis) Ping(ctx context.Context) error {
	_, err := r.do(ctx, "PING")
	return err
}

func (r *Redis) Get(ctx context.Context, key string) (string, bool, error) {
	v, err := r.do(ctx, "GET", key)
	s, ok := v.(string)
	return s, ok, err
}

func setArgs(key, val string, ttl time.Duration) []string {
	args := []string{"SET", key, val}
	if ttl > 0 {
		args = append(args, "PX", strconv.FormatInt(max(ttl.Milliseconds(), 1), 10))
	}
	return args
}

func (r *Redis) Set(ctx context.Context, key, val string, ttl time.Duration) error {
	_, err := r.do(ctx, setArgs(key, val, ttl)...)
	return err
}

func (r *Redis) SetNX(ctx context.Context, key, val string, ttl time.Duration) (bool, error) {
	v, err := r.do(ctx, append(setArgs(key, val, ttl), "NX")...)
	return v != nil, err
}

func (r *Redis) Del(ctx context.Context, key string) error {
	_, err := r.do(ctx, "DEL", key)
	return err
}

func (r *Redis) Incr(ctx context.Context, key string) (int64, error) {
	v, err := r.do(ctx, "INCR", key)
	n, _ := v.(int64)
	return n, err
}

// Uses the Redis clock so two Hosts share one consistent bucket.
const takeScript = `local t=redis.call('TIME') local now=t[1]+t[2]/1000000
local b=redis.call('HMGET',KEYS[1],'n','t') local burst,rate=tonumber(ARGV[1]),tonumber(ARGV[2])
local n=tonumber(b[1]) or burst local last=tonumber(b[2]) or now
n=math.min(burst,n+math.max(0,now-last)*rate) local ok=0
if n>=1 then n=n-1 ok=1 end
redis.call('HSET',KEYS[1],'n',n,'t',now) redis.call('EXPIRE',KEYS[1],math.ceil(burst/rate)+1)
return ok`

func (r *Redis) Take(ctx context.Context, key string, burst, perSec float64) (bool, error) {
	v, err := r.do(ctx, "EVAL", takeScript, "1", key,
		strconv.FormatFloat(burst, 'f', -1, 64), strconv.FormatFloat(perSec, 'f', -1, 64))
	n, _ := v.(int64)
	return n == 1, err
}
