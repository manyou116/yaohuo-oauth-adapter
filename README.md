# Yaohuo OAuth Adapter

A small, stateless OAuth broker that lets old and new new-api deployments use
Yaohuo through the built-in custom OAuth provider. It does not modify new-api,
does not access its database at runtime, and does not implement registration or
binding rewards.

## What it does

1. `/oauth/authorize` validates the adapter client and exact new-api callback,
   encrypts that callback with the original state, and redirects to Yaohuo using
   the same callback URI already authorized by Yaohuo.
2. The callback domain's reverse proxy intercepts Yaohuo's response and sends it
   to `/oauth/relay/callback`. The adapter wraps Yaohuo's code in a short-lived,
   purpose-separated AES-256-GCM broker code and returns it to the same domain.
3. `/oauth/token` validates the adapter client and both callback URLs, unwraps
   the broker code, and exchanges Yaohuo's code using the original callback
   used during authorization.
4. The upstream access token is discarded. The adapter returns a five-minute
   AES-256-GCM token containing only the normalized profile.
5. `/oauth/userinfo` decrypts that short-lived token and returns standard OAuth
   claims for new-api.

The adapter is stateless and can run multiple replicas without Redis. Its only
runtime dependency is the Yaohuo token endpoint.

## Endpoints

| Endpoint | Exposure | Purpose |
| --- | --- | --- |
| `GET /oauth/authorize` | Public | Browser authorization redirect |
| `GET /oauth/relay/callback` | Reverse proxy only | Intercepted Yaohuo callback relay |
| `POST /oauth/token` | Private where possible | Server-side broker code exchange |
| `GET /oauth/userinfo` | Private where possible | Server-side profile lookup |
| `GET /health/live` | Internal | Liveness check |
| `GET /health/ready` | Internal | Readiness and config fingerprint |

## Run locally

```bash
cp .env.example .env
openssl rand -hex 32
openssl rand -base64 32
docker compose up -d --build
curl http://127.0.0.1:18081/health/ready
```

The Compose service has both `image` and `build` configured. Local development
uses `docker compose up -d --build`; a server can use the published image with:

```bash
docker compose pull
docker compose up -d --no-build
```

Pushes to `main` publish `edge` and `sha-*` images to
`ghcr.io/manyou116/yaohuo-oauth-adapter`. Version tags such as `v1.0.0` publish
stable semantic-version tags and `latest`. See [docs/RELEASING.md](docs/RELEASING.md).

Use the first generated value for `ADAPTER_CLIENT_SECRET` and the second for the
`v1:` entry in `TOKEN_ENCRYPTION_KEYS`.

## SOCKS5 proxy

Set one of the following:

```env
SOCKS5_PROXY_URL=socks5h://127.0.0.1:7890
SOCKS5_PROXY_URL=socks5h://username:password@proxy.example.com:1080
```

Both `socks5://` and `socks5h://` are accepted. Yaohuo token traffic is dialed
through the SOCKS server and the hostname is sent to the proxy for resolution.
The browser-facing authorization page remains a redirect to Yaohuo; the adapter
does not proxy or rewrite Yaohuo HTML.

For a proxy running on the Docker host:

```env
SOCKS5_PROXY_URL=socks5h://host.docker.internal:7890
```

The example Compose file provides the Linux `host-gateway` mapping.

## new-api custom OAuth configuration

Create the provider in a disabled state first:

| Field | Value |
| --- | --- |
| Name | `妖火` |
| Slug | `yaohuo` |
| Authorization endpoint | `https://oauth.example.com/oauth/authorize` |
| Token endpoint | `http://yaohuo-oauth-adapter:8080/oauth/token` |
| UserInfo endpoint | `http://yaohuo-oauth-adapter:8080/oauth/userinfo` |
| Client ID | value of `ADAPTER_CLIENT_ID` |
| Client secret | value of `ADAPTER_CLIENT_SECRET` |
| Scopes | `profile` |
| Auth style | POST parameters or auto |
| User ID field | `sub` |
| Username field | `preferred_username` |
| Display name field | `name` |

The public callback remains:

```text
https://your-new-api.example.com/oauth/yaohuo
```

The exact URL must also be present in `ALLOWED_REDIRECT_URIS`.

Each callback domain must intercept its already-authorized `/oauth/yaohuo`
callback before it reaches new-api. Requests returned by the adapter contain
`adapter_relay=1` and must bypass interception. Example Caddy shape:

```caddy
@yaohuoDelivered {
    path /oauth/yaohuo
    query adapter_relay=1
}
handle @yaohuoDelivered {
    reverse_proxy new-api-frontend:5173
}
handle /oauth/yaohuo {
    rewrite * /oauth/relay/callback
    reverse_proxy yaohuo-oauth-adapter:8080
}
```

## Migrate existing bindings

The migration command is intentionally separate from the runtime server. It
supports PostgreSQL and never prints user IDs or Yaohuo IDs.

The custom provider must exist with slug `yaohuo` and must still be disabled:

```bash
export DATABASE_URL='postgresql://...'
go run ./cmd/migrate --mode dry-run
go run ./cmd/migrate --mode apply
go run ./cmd/migrate --mode verify
```

Or with the container image:

```bash
docker compose -f compose.example.yml run --rm \
  --entrypoint /app/migrate yaohuo-oauth-adapter \
  --mode dry-run --database-url "$DATABASE_URL"
```

`apply` uses a serializable transaction and aborts if:

- the provider is already enabled;
- legacy IDs contain duplicates;
- a user already has a different binding for this provider;
- an external OAuth ID points to another user; or
- post-migration coverage is incomplete.

For the currently inspected database, verification should report 1,517 source
bindings: 1,512 active users and 5 deleted users.

## Cutover while old and new versions run

1. Deploy and verify the adapter.
2. Create the disabled custom provider and run the binding migration.
3. Briefly disable the legacy Yaohuo login, wait for in-flight callbacks, then
   run `apply` again to capture any final legacy binding.
4. Set the legacy `YaohuoOAuthEnabled` option to `false`.
5. Enable the custom provider.
6. Restart or explicitly reload every old and new new-api instance so all
   in-memory OAuth registries resolve `yaohuo` to the custom provider.
7. Keep the same PostgreSQL database and `SESSION_SECRET` across versions.
8. Route each browser consistently to one application version; do not randomly
   mix a new frontend with old API endpoints.

Both versions then read and write `user_oauth_bindings`. Keep `users.yaohuo_id`
read-only for at least 30 days. Do not delete and recreate the custom provider:
deleting it also deletes its bindings.

## Key rotation

Multiple decryption keys may be configured:

```env
TOKEN_ENCRYPTION_KEYS=v2:<new-base64-key>,v1:<old-base64-key>
ACTIVE_TOKEN_KEY=v2
```

Keep the previous key for at least `TOKEN_TTL`, then remove it. New tokens use
the active key while old, unexpired tokens remain readable during rotation.

## Security properties

- Exact callback allowlist; no wildcard or query-string callbacks.
- Separate adapter credentials and upstream Yaohuo credentials.
- Upstream code exchange uses HTTP/1.1 and TLS 1.2 compatibility by default.
- Secrets, authorization codes, and access tokens are not logged.
- Token and UserInfo responses use `Cache-Control: no-store`.
- Runtime container is non-root, read-only, and drops Linux capabilities.
- Registration and binding rewards are intentionally unsupported.
