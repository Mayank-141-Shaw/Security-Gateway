Act as a senior security engineer. I want to learn how bot-detection API gateways work by building a lightweight reverse proxy from scratch in [Node.js with TypeScript / Go / Python FastAPI — pick one].

Build a clean, modular starter project that sits in front of an existing backend API (running on http://localhost:8080) and implements the following layers in order:

1. **Reverse Proxy Core:** Forward allowed HTTP requests (preserving headers, methods, and bodies) to the upstream backend and return the response.
2. **Redis Sliding-Window Rate Limiter:** Track requests per IP in Redis. Block clients exceeding 15 requests per 10 seconds with a `429 Too Many Requests` response.
3. **Header & Browser Heuristic Check:** Inspect incoming requests for anomalies common in AI agents and CLI scripts (e.g., missing `Accept-Language`, missing `Sec-Fetch-*` headers on browser routes, or known headless User-Agents). Assign a risk score rather than blocking immediately.
4. **Proof-of-Work (PoW) Clearance Gate:** If a request's risk score is above a threshold or lacks a valid `clearance_token` JWT cookie, return a `403` with a lightweight JavaScript challenge payload (SHA-256 nonce puzzle) that the client solves and submits to `/__gateway/verify` to earn a 15-minute `HttpOnly` clearance cookie.
5. **Honeypot Route:** Create a decoy `/api/v1/internal-debug` endpoint that automatically blacklists the requesting IP in Redis for 24 hours if accessed.

Provide:

- Complete folder structure
- Setup instructions (including a `docker-compose.yml` for Redis)
- Well-commented, production-style code for each middleware layer
- A short test script using `curl` to verify that normal requests get challenged while solved PoW tokens pass through.
