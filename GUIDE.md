# Bot-Detection Security Gateway — Self-Paced Learning & Build Checklist

> **How to use this guide:** Work through one phase at a time. Do not skip ahead until you pass the **Verification Checkpoint** at the end of each phase. Check off `[x]` as you go.

---

## Phase 0: Environment & Threat Model Setup

**Security Objective:** Establish an isolated local testbed (Redis + Mock Upstream) and understand the order of defense layers.

- [ ] **0.1** Create `docker-compose.yml` with `redis:7-alpine` on port `6379` using `--appendonly yes` (AOF persistence so IP bans survive container restarts).
- [ ] **0.2** Start Redis and verify health:
  - `docker compose up -d`
  - `docker exec security-gateway-redis redis-cli PING` → expect `PONG`.
- [ ] **0.3** Initialize the Go module and install dependencies:
  - `go mod init github.com/pixelguy/security-gateway`
  - `go get github.com/redis/go-redis/v9`
  - `go get github.com/golang-jwt/jwt/v5`
- [ ] **0.4** Build `cmd/mock-upstream/main.go` listening on `:8080` that echoes `{ method, path, query, headers, body }` as JSON.
  - *Security detail:* Wrap `r.Body` with `io.LimitReader(r.Body, 1<<20)` (1 MB) to prevent memory-exhaustion DoS.

### Checkpoint 0
- [ ] Run `go run ./cmd/mock-upstream` and `curl -s http://localhost:8080/test?a=1` → returns JSON echoing `/test` and `a=1`.

---

## Phase 1: Layer 1 — Reverse Proxy Core & Server Hardening

**Security Objective:** Forward legitimate traffic transparently while hardening the HTTP server against slow-loris/resource-exhaustion attacks and hop-by-hop header smuggling.

- [ ] **1.1** Create `internal/config/config.go` to load `GATEWAY_ADDR` (`:8000`), `UPSTREAM_URL` (`http://localhost:8080`), `REDIS_ADDR`, `JWT_SECRET`, and layer thresholds from environment variables.
- [ ] **1.2** Create `internal/proxy/reverse_proxy.go` using `httputil.ReverseProxy`:
  - Use the modern `Rewrite` callback (not the deprecated `Director`) so Go automatically strips hop-by-hop headers (`Connection`, `TE`, `Transfer-Encoding`, `Upgrade`) that could otherwise be abused for HTTP request smuggling.
  - Call `pr.SetURL(target)` and `pr.SetXForwarded()`.
  - Implement `ErrorHandler` to log the real error server-side and return a generic `502 Bad Gateway` (never leak internal upstream IPs or stack traces to clients).
- [ ] **1.3** Create `internal/middleware/chain.go`:
  - Implement `Chain(h http.Handler, mws ...Middleware) http.Handler` looping **backwards** (`len(mws)-1` down to `0`).
  - Implement `ClientIP(r *http.Request) string` checking `X-Forwarded-For` → `X-Real-IP` → `net.SplitHostPort(r.RemoteAddr)`.
- [ ] **1.4** Create `cmd/gateway/main.go` with explicit `http.Server` timeouts:
  - `ReadHeaderTimeout: 10 * time.Second` (mitigates **Slowloris** attacks where bots trickle headers byte-by-byte).
  - `ReadTimeout: 30s`, `WriteTimeout: 30s`, `IdleTimeout: 60s`.
  - Add graceful shutdown on `SIGINT` / `SIGTERM`.

> **Deep-Dive Security Note — IP Spoofing:**
> If your gateway is exposed directly to the internet (not behind a trusted reverse proxy/CDN like Cloudflare or AWS ALB), trusting `X-Forwarded-For` lets any attacker bypass rate limits and IP bans simply by sending `X-Forwarded-For: 1.2.3.4`. In production, only parse forwarding headers when `r.RemoteAddr` belongs to a trusted proxy CIDR.

### Checkpoint 1
- [ ] Start both `mock-upstream` (`:8080`) and `gateway` (`:8000`).
- [ ] Run `curl -i -X POST -H "X-Custom: test" -d '{"ok":true}' http://localhost:8000/api/ping` → returns `200 OK` from `:8080` with `X-Custom`, `X-Forwarded-For`, and `{"ok":true}` intact.

---

## Phase 2: Layer 2 — Atomic Redis Sliding-Window Rate Limiter

**Security Objective:** Stop volumetric floods (`429 Too Many Requests`) without the boundary-burst flaw of fixed-window counters or the race conditions of non-atomic Redis reads/writes.

- [ ] **2.1** Understand why naive implementations fail:
  - *Fixed Window (`INCR` + `EXPIRE`):* 15 requests at `t=9.9s` + 15 requests at `t=10.1s` = 30 requests in 0.2s.
  - *Non-atomic Go `ZCARD` + `ZADD`:* Under concurrency, 20 goroutines can all read `count = 14` simultaneously and all get allowed (TOCTOU race condition).
- [ ] **2.2** Create `internal/middleware/ratelimit.go` using a `redis.NewScript(...)` Lua script on key `gateway:rl:<ip>`:
  1. `ZREMRANGEBYSCORE key "-inf" (now_ms - window_ms)` — evict timestamps older than 10 seconds.
  2. `count = ZCARD key` — count active requests in the window.
  3. If `count >= limit`: read oldest score (`ZRANGE key 0 0 WITHSCORES`), calculate `retry_ms`, and return `{0, count, retry_ms}`.
  4. Else: `ZADD key now_ms "<now_ms>-<now_nano>"` (unique member prevents same-ms collisions), `PEXPIRE key window_ms`, and return `{1, count + 1, 0}`.
- [ ] **2.3** Set `X-RateLimit-Limit` and `X-RateLimit-Remaining` headers on every response.
- [ ] **2.4** On block (`allowed == 0`), set `Retry-After` (in seconds) and return `429 Too Many Requests`.
- [ ] **2.5** Decide failure mode on Redis error: implement **fail-open** (log error and allow request) vs **fail-closed** (`503`). Understand why availability-critical gateways fail-open while auth-critical endpoints fail-closed.

### Checkpoint 2
- [ ] Send 17 rapid requests:
  ```bash
  for i in $(seq 1 17); do curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8000/api/ping; done
  ```
- [ ] Confirm requests 1–15 return `200` and requests 16–17 return `429`.
- [ ] Inspect the live Sorted Set in Redis:
  `docker exec security-gateway-redis redis-cli ZRANGE "gateway:rl:127.0.0.1" 0 -1 WITHSCORES`

---

## Phase 3: Layer 3 — Header & Browser Heuristic Scorer

**Security Objective:** Fingerprint non-browser clients (AI agents, CLI scripts, headless browsers) using a weighted risk score rather than brittle single-header blocks.

- [ ] **3.1** Add unexported `contextKey` + `WithRiskScore` / `RiskScoreFromContext` helpers to `internal/middleware/chain.go`.
- [ ] **3.2** Create `internal/middleware/heuristics.go` and score each request:
  - Missing `User-Agent`: `+30`
  - Known automated UA (`curl/`, `python-requests`, `httpx`, `go-http-client`, `headlesschrome`, `playwright`, `puppeteer`, `selenium`, `axios/`, `node-fetch`): `+45`
  - Missing `Accept-Language`: `+25`
  - Missing both `Sec-Fetch-Site` and `Sec-Fetch-Mode`: `+20`
  - Missing `Accept` or `Accept: */*`: `+10`
- [ ] **3.3** Attach `X-Gateway-Risk-Score` to the response header and store `(score, reasons)` in `r.Context()`.

> **Deep-Dive Security Note — Evasion vs. Defense-in-Depth:**
> A sophisticated bot can spoof `User-Agent` and `Accept-Language`. That is why heuristics are only a **triage signal** feeding Layer 4 (PoW), never your sole defense. In production, gateways also check **TLS JA3/JA4 fingerprints** and **HTTP/2 SETTINGS frame order**, which are much harder for scripts to fake.

### Checkpoint 3
- [ ] `curl -i http://localhost:8000/api/ping` → check `X-Gateway-Risk-Score` header is `>= 90`.
- [ ] `curl -i` with full browser headers (`Mozilla/5.0`, `Accept-Language`, `Sec-Fetch-Site: none`, `Sec-Fetch-Mode: navigate`, `Accept: text/html`) → `X-Gateway-Risk-Score: 0`.

---

## Phase 4: Layer 4 — Proof-of-Work (PoW) Clearance Gate

**Security Objective:** Impose asymmetric CPU cost on suspicious clients via a stateless SHA-256 nonce puzzle, then issue a short-lived, IP-bound `HttpOnly` JWT clearance cookie.

- [ ] **4.1** Create `internal/pow/pow.go` with four functions:
  - `GenerateChallenge(secret, clientIP, difficulty)`: 16-byte `crypto/rand` hex `salt` + 2-minute HS256 JWT (`{ salt, difficulty, ip, sub: "pow-challenge", exp }`).
  - `ParseChallenge(secret, tokenStr)`: verify HMAC algorithm (`*jwt.SigningMethodHMAC` check prevents `alg=none` JWT attacks!), signature, expiry, and `sub`.
  - `VerifySolution(salt, nonce, difficulty)`: verify `sha256(salt + ":" + nonce)` hex output starts with `strings.Repeat("0", difficulty)`.
  - `MintClearanceToken` & `VerifyClearanceToken`: 15-minute HS256 JWT bound to `clientIP`.
- [ ] **4.2** Create `internal/middleware/pow.go`:
  - If `clearance_token` cookie is present and valid for `ClientIP(r)` → allow through.
  - Else if `riskScore < riskThreshold` (e.g., `< 40`) → allow through.
  - Else → return `403 Forbidden`:
    - Return JSON (`{ challenge, salt, difficulty, verify_url }`) when `Accept` includes `application/json`.
    - Otherwise return an HTML page with an inline WebCrypto (`crypto.subtle.digest("SHA-256", ...)`) solver that POSTs `{ challenge, nonce }` to `/__gateway/verify` and reloads on `200 OK`.
- [ ] **4.3** Create `internal/handlers/verify.go` for `POST /__gateway/verify`:
  - Enforce `POST` only and `http.MaxBytesReader(w, r.Body, 4096)`.
  - Validate challenge JWT, IP match, and SHA-256 nonce.
  - Set `clearance_token` cookie with:
    - `HttpOnly: true` (prevents XSS `document.cookie` exfiltration)
    - `SameSite: http.SameSiteLaxMode` (CSRF protection)
    - `MaxAge: 900` (15 minutes)
    - `Secure: r.TLS != nil` (always `true` behind HTTPS in production)
- [ ] **4.4** Wire routes in `cmd/gateway/main.go` so `/__gateway/verify` is registered **outside** `PoWGate`.

> **Deep-Dive Security Note — Replay & Botnet Sharing:**
> 1. **Why 2-minute challenge expiry?** Prevents pre-computing a stockpile of challenges.
> 2. **Why bind `ip` in both JWTs?** Prevents one fast solver machine from distributing solved cookies to 1,000 scraper IPs.
> 3. *(Bonus hardening)* Notice a single 2-minute challenge JWT could theoretically be solved once and replayed multiple times within 2 minutes to mint cookies. How would you prevent that? (Hint: store a `jti` claim in Redis `SETNX` on `/__gateway/verify`.)

### Checkpoint 4
- [ ] `curl -i -H "Accept: application/json" http://localhost:8000/api/ping` → returns `403` with `challenge`, `salt`, `difficulty`.
- [ ] Solve the SHA-256 puzzle for `nonce`, POST to `/__gateway/verify` with `-c cookies.txt` → returns `200` and sets `Set-Cookie: clearance_token=...; HttpOnly`.
- [ ] Re-run `curl -i -b cookies.txt http://localhost:8000/api/ping` → returns `200 OK` from `:8080`!
- [ ] Open `http://localhost:8000/api/ping` in a real browser (or headless browser) and watch the JS solver auto-solve and reload.

---

## Phase 5: Layer 5 — Honeypot Route & Global IP Blacklist

**Security Objective:** Trap vulnerability scanners and directory-bruteforcers probing hidden admin/debug endpoints and ban them at the perimeter for 24 hours.

- [ ] **5.1** Create `internal/handlers/honeypot.go` for `/api/v1/internal-debug`:
  - Execute `rdb.Set(ctx, "gateway:blacklist:"+ip, "honeypot:/api/v1/internal-debug", 24*time.Hour)`.
  - Log IP + `User-Agent` and return `403 Forbidden`.
- [ ] **5.2** Create `internal/middleware/blacklist.go`:
  - Check `rdb.Get(ctx, "gateway:blacklist:"+ip)` at the very front of the middleware chain (before `SlidingWindowRateLimiter` and `PoWGate`).
  - If key exists, immediately return `403 Forbidden`.
- [ ] **5.3** Update `cmd/gateway/main.go` so `rootHandler` wraps `mux` with `IPBlacklist` → `SlidingWindowRateLimiter`.

### Checkpoint 5
- [ ] Hit the honeypot: `curl -i http://localhost:8000/api/v1/internal-debug` → `403`.
- [ ] Verify even a valid browser request or solved `clearance_token` from your IP is now blocked: `curl -i -b cookies.txt http://localhost:8000/api/ping` → `403`.
- [ ] Inspect the ban & TTL in Redis:
  `docker exec security-gateway-redis redis-cli TTL "gateway:blacklist:127.0.0.1"`
- [ ] Unban yourself to continue testing:
  `docker exec security-gateway-redis redis-cli DEL "gateway:blacklist:127.0.0.1"`

---

## Phase 6: Bonus Hardening Challenges (Optional)

Once all 5 checkpoints pass, try these real-world security upgrades on your own:
- [ ] **One-Time Challenge Nonce (`jti`):** Add a unique `ID` (`jti`) to `ChallengeClaims` and mark it consumed in Redis (`SET gateway:pow:used:<jti> 1 EX 120 NX`) inside `/__gateway/verify` to prevent challenge replay within the 2-minute window.
- [ ] **Trusted Proxy CIDR Check:** Update `ClientIP(r)` so `X-Forwarded-For` is ignored unless `r.RemoteAddr` is in a configured `TRUSTED_PROXY_CIDR`.
- [ ] **Unit & Integration Tests:** Write `httptest.NewServer` tests in Go for `SlidingWindowRateLimiter`, `BrowserHeuristics`, `PoWGate`, and `HoneypotHandler`.
