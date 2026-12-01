# secure-sharing

Password-protected file sharing on `https://secure-sharing.guber.dev`.
Upload a file, set a password, get a unique link. Only someone with both the link and
the password can download it.

One Node file, no dependencies, no database. ~330 lines of server, 3 static pages.

## Security model

| Property | How |
|---|---|
| Encryption at rest | AES-256-GCM, key = `scrypt(password, per-file salt)` (N=2¹⁵, r=8, p=1). The key is never written to disk; the blob on disk is ciphertext only. |
| Wrong password | Rejected by a HMAC verifier derived from the same key — no password hash table, no plaintext comparison. Constant-time compare. |
| Tampering | GCM auth tag stored in `meta.json`; a modified blob fails the pipeline and the response is cut. |
| Brute force | 5 free attempts, then exponential lockout (30 s → 15 min, per share) + 120 unlock tries/hour/IP. |
| Link guessing | 128-bit random id (22 chars, base64url). |
| Download URL | Issued only after a correct password: random grant token, 2-minute TTL, bound to one share, held in memory. |
| XSS / framing | Share pages are static; every response is `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`; HTML pages carry a strict CSP (no inline script, no frames). |
| Downloads | Always `application/octet-stream` + `Content-Disposition: attachment` — an uploaded `.html` cannot execute in the origin. |
| Abuse | 30 uploads/hour/IP, per-file cap `MAX_BYTES` (200 MB), total store cap `MAX_TOTAL` (20 GB) → `507`. A file above 100 MB is sent as 64 MB slices, because the Cloudflare edge refuses any single request body above that. |
| Retention | `Delete file after` = 1 h / 3 h / 5 h / 1 day / 1 week / **1 year** (max), plus an optional download limit. Both are enforced on unlock and on grab; the file and its metadata are then deleted permanently by an hourly sweep and at boot — there is no recovery path. |

The honest limitation: this is server-side encryption. The process holds the derived key for
the ~2 minutes a download grant lives, so the server can decrypt a file while someone is
downloading it with a valid password — it cannot decrypt anything at rest. A true
zero-knowledge variant would move AES-GCM into the browser (WebCrypto) and cost chunking
for large files; not implemented here.

## API

Upload (body is the raw file, so metadata rides in headers — base64 of UTF-8):

```bash
curl -X PUT https://secure-sharing.guber.dev/api/files \
  -H 'Content-Type: application/octet-stream' \
  -H "x-name: $(printf 'report.pdf' | base64 -w0)" \
  -H "x-password: $(printf 'my long password' | base64 -w0)" \
  -H 'x-expires-in: 86400' \
  -H 'x-max-downloads: 0' \
  --data-binary @report.pdf
# => {"id":"…","url":"/f/…","expiresAt":1796…,"maxDownloads":0}
```

Bigger than one request body? Same headers on a session, then slices (each ≤ 64 MB):

```bash
ID=$(curl -sS -X POST https://secure-sharing.guber.dev/api/files \
  -H "x-name: $(printf 'big.bin' | base64 -w0)" \
  -H "x-password: $(printf 'my long password' | base64 -w0)" \
  -H 'x-expires-in: 86400' -H 'x-max-downloads: 0' \
  -H "x-size: $(stat -c%s big.bin)" | python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])')
split -b 64M big.bin part.
off=0
for f in part.*; do
  curl -sS -X PUT "https://secure-sharing.guber.dev/api/files/$ID/chunk" \
    -H "x-offset: $off" --data-binary @"$f"      # 200 = keep going, 201 = share is ready
  off=$((off + $(stat -c%s "$f")))
done
```

Grab it back:

```bash
ID=<id from upload>
URL=$(curl -sS -X POST https://secure-sharing.guber.dev/api/files/$ID/unlock \
  -H 'content-type: application/json' -d '{"password":"my long password"}' \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["url"])')
curl -sS -OJ "https://secure-sharing.guber.dev$URL"
```

Other routes: `GET /api/files/:id/info` (name + size + expiry, public to link holders),
`GET /api/files` and `DELETE /api/files/:id` (require `Authorization: Bearer $ADMIN_TOKEN`),
`GET /healthz`.

## Run it

Requires Node 22+, no dependencies.

```bash
PORT=8798 DATA_DIR=./data ADMIN_TOKEN=$(openssl rand -hex 24) node server.mjs
# then: http://127.0.0.1:8798
```

Keep it on loopback and publish it through your reverse proxy of choice (this instance runs
behind a dedicated Cloudflare Tunnel → `127.0.0.1:8798`, so TLS and the edge are not the app's
problem). A systemd user unit is enough:

```ini
[Service]
WorkingDirectory=%h/secure-sharing
EnvironmentFile=%h/.config/secure-sharing/env
ExecStart=/usr/bin/node %h/secure-sharing/server.mjs
Restart=always
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=%h/secure-sharing/data
```

`EnvironmentFile` holds `PORT`, `DATA_DIR`, `MAX_BYTES`, `MAX_TOTAL`, `ADMIN_TOKEN` (0600).
`MAX_BYTES` (200 MB) is the whole file. One request body may not exceed 100 MB because Cloudflare
refuses it with its own `413`, so anything above that is sent as 64 MB slices — `POST /api/files`
opens a session, `PUT /api/files/:id/chunk` appends each slice through the same cipher, and the
slice that reaches the declared size finalizes the share. `/healthz` publishes `maxBytes`,
`directMax` and `chunkMax`; the page reads them, so the dropzone label, the pre-check and the
upload path stay in sync.

Self-check: `node test/check.mjs` — 17 assertions against a throwaway instance on port 8899.
The UI files are read per request, so a change needs only a restart.

Backup: `data/` is ciphertext — copying it is safe but useless without the passwords.
Nothing else needs backing up except `server.mjs` and `public/`.
