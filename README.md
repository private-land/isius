# isius

Ping/TCP/HTTP/HTTPS monitoring agent server

# Usage

```
% ./isius -h
Usage:
  isius [OPTIONS]

Application Options:
  -v, --version                 Show version
  -l, --listen=                 address to bind (default: 0.0.0.0)
  -p, --port=                   Port number to bind (default: 3000)
      --access-log-dir=         directory to store logfiles
      --access-log-rotate=      Number of rotation before remove logs (default: 30)
      --access-log-rotate-time= Interval time between file rotation (default: 24h)
      --read-timeout=           timeout of reading request (default: 30s)
      --write-timeout=          timeout of writing response (default: 90s)
      --shutdown-timeout=       timeout to wait for all connections to be closed. (default: 1h)
      --mount-api-on=           url path to mount api on
      --default-user-agent=     default user-agent string for http monitor (default: isisu-monitor-agent)

Help Options:
  -h, --help                    Show this help message
```

# APIs

## X-Timeout header

`X-Timeout` is exist in request, isisu use it as timeout seconds to monitor.

The value must be a positive integer that fits in a Go duration. Invalid
values return HTTP 400 with code 3. The timeout includes DNS resolution and
network operations; cancellation releases in-flight probe resources.

## {ip} parameter

{ip} parameter can accept IPv4 Address, IPv6 Address and hostname string.
When a hostname string given as {ip} parameter, isius resolve it as a IPv4 Address.

## Ping

`/check_ping/{ip}` or 
`/check_ping/{count:[0-9]+}/{interval:[0-9]+}/{timeout_per_ping:[0-9]+}/{ip}`

interval and timeout(timeout per ping) is millisenconds.

example

```
% curl -v localhost:3000/check_ping/3/10/1000/8.8.8.8 
*   Trying ::1...
* TCP_NODELAY set
* Connected to localhost (::1) port 3000 (#0)
> GET /check_ping/3/10/1000/8.8.8.8 HTTP/1.1
> Host: localhost:3000
> User-Agent: curl/7.64.1
> Accept: */*
> 
< HTTP/1.1 200 OK
< Date: Fri, 09 Apr 2021 02:48:37 GMT
< Content-Length: 108
< Content-Type: text/plain; charset=utf-8
< 
{"code":0,"metric":"success:3,error:0,max:21.080475,average:16.355943,90_percentile:21.080475","errors":[]}
* Connection #0 to host localhost left intact
* Closing connection 0
```

When all ping request/response was succeeded, isius return 200 OK and code with 0.
When all ping request/response was failed, isius return 500 Internal Server Error and code with 2.
Other, isius return 500 Internal Server Error and code with 1.

## TCP

`/check_tcp/{ip}/{port:[0-9]+}`

```
% curl -v -H 'X-Timeout: 5' localhost:3000/check_tcp/1.1.1.1/53 
*   Trying ::1...
* TCP_NODELAY set
* Connected to localhost (::1) port 3000 (#0)
> GET /check_tcp/1.1.1.1/53 HTTP/1.1
> Host: localhost:3000
> User-Agent: curl/7.64.1
> Accept: */*
> X-Timeout: 5
> 
< HTTP/1.1 200 OK
< Date: Fri, 09 Apr 2021 02:51:35 GMT
< Content-Length: 52
< Content-Type: text/plain; charset=utf-8
< 
{"code":0,"metric":"duration:0.100264","errors":[]}
* Connection #0 to host localhost left intact
* Closing connection 0
```

When error occured in connectiion, isius return 500 Internal Server Error and code with 2.

## HTTP

`/{http_scheme:check_https?}/{method:(?:GET|HEAD|get|head)}/{port:[0-9]+}/{expected_status:[0-9][0-9][0-9]}` 

`/{http_scheme:check_https?}/{method:(?:GET|HEAD|get|head)}/{port:[0-9]+}/{expected_status:[0-9][0-9][0-9]}/{host}`

`/{http_scheme:check_https?}/{method:(?:GET|HEAD|get|head)}/{port:[0-9]+}/{expected_status:[0-9][0-9][0-9]}/{host}/{path:.*}`

If vhost is not required, give host `-`.

```
% curl -v localhost:3000/check_http/get/80/200/httpbin.org/ 
*   Trying ::1...
* TCP_NODELAY set
* Connected to localhost (::1) port 3000 (#0)
> GET /check_http/get/34.231.30.52/80/200/httpbin.org/ HTTP/1.1
> Host: localhost:3000
> User-Agent: curl/7.64.1
> Accept: */*
> 
< HTTP/1.1 200 OK
< Date: Fri, 09 Apr 2021 13:20:46 GMT
< Content-Length: 52
< Content-Type: text/plain; charset=utf-8
< 
{"code":0,"metric":"duration:0.360751","errors":[]}
* Connection #0 to host localhost left intact
* Closing connection 0
```

```
% curl -v -H 'X-Timeout: 5' localhost:3000/check_https/get/200/httpbin.org/delay/8
*   Trying ::1...
* TCP_NODELAY set
* Connected to localhost (::1) port 3000 (#0)
> GET /check_https/get/34.231.30.52/443/200/httpbin.org/delay/8 HTTP/1.1
> Host: localhost:3000
> User-Agent: curl/7.64.1
> Accept: */*
> X-Timeout: 5
>
< HTTP/1.1 500 Internal Server Error
< Date: Fri, 09 Apr 2021 13:18:23 GMT
< Content-Length: 120
< Content-Type: text/plain; charset=utf-8
<
{"code":2,"metric":"duration:5.003139","errors":["Get \"https://httpbin.org:443/delay/8\": context deadline exceeded"]}
* Connection #0 to host localhost left intact
* Closing connection 0
```

When error occured in request or could not get expected status code , isius return 500 Internal Server Error and code with 2.

Each HTTP(S) probe opens a fresh target connection and closes it after the
probe, including HTTP/2 connections. Truncated responses and response-body
read errors return code 2 rather than a healthy result.

## QUIC

`/check_quic/{ip}/{port:[0-9]+}`

Sends up to 3 sequential QUIC long-header packets with a *grease* version
(RFC 9000 §15) and waits for the RFC 9000 §6 Version Negotiation response.
The probe short-circuits on the first valid VN response. No QUIC handshake,
TLS, or SNI is performed. Plain QUIC servers may respond; servers using
packet obfuscation (such as Salamander) cannot be checked with this endpoint.

Default `X-Timeout` is 3 seconds. Internal retry parameters are fixed:
3 attempts, 800ms per-attempt deadline, 100ms inter-attempt gap. Per-attempt
deadlines automatically shrink so the total stays within `X-Timeout`.

```
% curl -v -H 'X-Timeout: 3' localhost:3000/check_quic/cloudflare-quic.com/443
> GET /check_quic/cloudflare-quic.com/443 HTTP/1.1
> X-Timeout: 3
>
< HTTP/1.1 200 OK
< Content-Length: 64
< Content-Type: text/plain; charset=utf-8
<
{"code":0,"metric":"success:1,attempts:1,duration:0.180432","errors":[]}
```

When at least one VN response is received, isius returns 200 OK and code 0.
The metric `success:M,attempts:N,duration:X.XXX` exposes how many of the
attempts succeeded and how many ran. On full failure, isius returns 500 and
code 2 with one error per failed attempt.

**Semantics.** A valid response proves UDP/QUIC reachability from this
vantage. No response can also result from packet loss, missing Version
Negotiation support or packet obfuscation. This endpoint does not complete
a TLS handshake or test SNI/ALPN compatibility. Use `check_hy2` for Hy2 nodes;
a failed VN probe alone is not proof of censorship.

## Hysteria2 reachability

`POST /check_hy2/{ip}/{port}` performs a real QUIC v1 / TLS 1.3 handshake
with ALPN `h3`, optionally wrapped in Salamander. This differs from
`check_quic`, which only sends an unencrypted Version Negotiation trigger.
Literal IPv4/IPv6 targets avoid DNS. Hostnames are resolved to IPv4 inside
the same request deadline, supporting nodes without panel registrations.
Resolution failures return code 3 and must not trigger IP rotation.

```sh
curl -H 'Content-Type: application/json' -H 'X-Timeout: 3' \
  --data '{"server_name":"example.com","obfs_password":"example-secret"}' \
  http://localhost:3000/check_hy2/192.0.2.1/443
```

Both JSON fields are optional. An empty `obfs_password` selects plain QUIC;
a nonempty password must contain 4–1024 bytes. Requests are limited to 4096
bytes. Secrets must be in the JSON body, never the URL; responses and access
logs do not echo them. The normal API mount prefix also applies.

The default deadline is 3 seconds; `X-Timeout` accepts a total budget of
1–10 seconds. A separate 3-second handshake idle limit ends probes with no
responses even when a larger total budget is supplied. QUIC handles
retransmission within these limits. Up to 64 Hy2 probes run at once;
excess requests immediately return HTTP 503 / code 3 rather than queue.

- HTTP 200 / code 0: the handshake completed. No user credentials or proxy
  traffic are required; self-signed certificates are accepted.
- HTTP 500 / code 2: handshake deadline or target UDP reachability failure.
- HTTP 400 / code 3: malformed or invalid probe configuration.
- HTTP 500 / code 3: local detector, TLS/ALPN compatibility or cancellation error.
- HTTP 503 / code 3: detector capacity exhausted.

Code 2 is a failure from this vantage, not independent proof of censorship.
A wrong but well-formed obfuscation password is indistinguishable from
silently dropped packets; callers must use current node configuration.
Existing installations must add this POST route to any reverse-proxy path
allowlist before enabling Hy2 checks. Missing routes and other API errors
must remain unknown and must not trigger IP rotation.
