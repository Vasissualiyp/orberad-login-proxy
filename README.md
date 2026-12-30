# orberad-login-proxy

<img src="docs/orberad.svg" align="right" width="72" alt="The logo of Orberad">

Sign in to the web page of [Orberad](https://github.com/Vasissualiyp/orberad) as the user that your reverse proxy names. If
Authelia, Authentik, Caddy or oauth2-proxy already signs you in, you do not sign in a second time.

<img src="docs/screenshots/sign-in.png" width="660" alt="The login page with the button Continue with Authelia and, below it, pairing with a code from the host">

## What it does

- Takes the user name that your proxy puts into a request header, on a listener that you mark as
  the proxy's.
- Lets in the users you have listed on the host, and nobody else.
- Signs in by itself when you open the login page; the button **Continue with Authelia** (or your
  proxy's name) is there after you signed out.
- Asks you once to confirm each new kind of browser.
- Leaves pairing with `orberad web pair` and the other sign-in methods alone, whatever happens to the
  proxy.

## What you need

- [Orberad](https://github.com/Vasissualiyp/orberad) with plugin interface 1.13 or newer (below 2).
- A reverse proxy that signs people in and speaks HTTPS to browsers.
- `web.public_url` set to the address you open the server at.
- A listener with `trust = "proxy"`: a unix socket in a directory only you can write, or TCP with
  `proxy_peers` and a `proxy_secret_file`
  ([behind a reverse proxy](https://github.com/Vasissualiyp/orberad/blob/main/docs/deploy/reverse-proxy.md)).

No other plugin is needed.

## Install

1. [Install Orberad](https://github.com/Vasissualiyp/orberad#install).
2. Add the plugin:

   ```sh
   orberad plugin add https://github.com/Vasissualiyp/orberad-login-proxy
   ```

3. Add to `config.toml` (this is for Caddy with `basic_auth`; other proxies are under
   [Recipes](#recipes)):

   ```toml
   [web]
   public_url = "https://agents.example.com"

   [[web.listen]]
   address = "unix:/home/alice/.local/state/orberad/run/proxy.sock"
   trust = "proxy"
   identity_headers = ["remote-user"]

   [plugins.login-proxy]
   preset = "caddy"
   ```

4. Set up your proxy (see [Recipes](#recipes)), list your own user at it, and restart the server
   (`orberad web restart`):

   ```sh
   orberad web login add identity login-proxy alice
   ```

5. Check it: `orberad login-proxy check`. Every line should say `ok`, or `warn` for something you
   accept:

   ```
   ok    config      the user is named by remote-user
   ok    listener    unix:/home/alice/.local/state/orberad/run/proxy.sock
   ok    headers     passed on by unix:/home/alice/.local/state/orberad/run/proxy.sock
   ok    public_url  set
   warn  socket      every process of yours, agents included, can claim any user on this socket
   ok    machines    you confirm each new kind of browser once
   ok    identity    somebody is listed
   ```

### From a checkout

Name the folder in the config file in place of `orberad plugin add`, then restart the server:

```toml
[plugins]
paths = ["~/src/orberad-login-proxy"]
```

### Update, switch off, remove

```sh
orberad plugin update login-proxy      # for a plugin added from git
orberad plugin disable login-proxy     # `orberad plugin enable login-proxy` turns it on again
orberad plugin remove login-proxy      # keeps your settings; --purge deletes its stored data too
orberad web restart                    # after any of these
```

A checkout named in `[plugins] paths` is updated with `git pull` and removed by taking it out of the
file. More: [plugins in Orberad](https://github.com/Vasissualiyp/orberad/blob/main/docs/plugins.md).

## Use it: the first sign-in

The login page offers this method only once at least one of its users is listed. So list yourself
first; opening the page before that shows only pairing.

1. After steps 3 and 4 of Install, `orberad login-proxy check` says whether somebody is listed. While
   nobody is, it prints the command:
   `orberad web login add identity login-proxy YOUR-USER-AT-THE-PROXY`
2. Run it with your user name at the proxy (the value of the preset's user header), **for your own
   user only**.
3. Open the site through the proxy. The page says the machine is new. Confirm it once with a code
   from `orberad web pair`, a passkey, or a password with its authenticator code. After that it signs
   in by itself. Each new kind of browser is confirmed once.

**If you do not know your name there** (Authentik's uid, for example), run
`orberad web login try login-proxy`. It shows the button for 10 minutes and lets nobody in. Open the
site through the proxy, press the button (you are refused), run `orberad login-proxy seen`, run the
command it prints for you, and reload.

**A server reachable from the internet needs a sign-in method before it starts**, and showing the
button is none. With no other method yet, run `orberad web login add password --totp` first (you can
remove it later), or list your user directly.

`[login.login-proxy] confirm_new_machines = false` turns the confirmation off: then any browser of
a listed user is let in, and revoking a device keeps out only that one kind of browser ([more](docs/security.md)).

After signing in, the page **Devices and sign-in** shows the session and the listed user:

<img src="docs/screenshots/devices.png" width="660" alt="The Devices and sign-in page: this device is signed in as alice@example.com by Authelia, and the user alice is listed">

The pictures were taken with the stand-in proxy of the tests, the `authelia` preset and made-up data.

## Settings

The section is `[plugins.login-proxy]`. Without it the method is off. Every setting is changed in
the config files only: none can be changed from the web page, and a saved web setting is ignored.

| Setting | Meaning | Default |
|---|---|---|
| `preset` | `authelia`, `authentik`, `caddy` or `oauth2-proxy` | none |
| `user_header` | The header that names the user | from the preset |
| `label_header` | A header with a readable name, only for display | from the preset |
| `label` | The name on the button, 1 to 40 characters | from the preset, else `Proxy sign-in` |

The base's own setting `[login.login-proxy] confirm_new_machines` (default `true`) asks you to confirm each
new kind of browser once ([what that protects](docs/security.md)).

A section needs a `preset` or a `user_header`; explicit keys win over the preset. A header name is
written in lower case and must be one that the server passes to sign-in methods (such as
`remote-user`, `x-user`, `x-auth-request-user`), not `x-forwarded-*`, `tailscale-*` or
Cloudflare's unsigned `cf-*` (use the login-cloudflare plugin for those). An unknown
key or a bad value turns the method off; the server still starts.

The header must also be in `identity_headers` of the proxy listener. `orberad login-proxy check` says
when it is not, and prints the line to add.

| Preset | User (the identity) | Readable name | Checked against, 2026-12-26 |
|---|---|---|---|
| `authelia` | `remote-user` | `remote-email` | [trusted header SSO](https://www.authelia.com/integration/trusted-header-sso/introduction/), [Caddy](https://www.authelia.com/integration/proxies/caddy/) |
| `authentik` | `x-authentik-uid` | `x-authentik-username` | [proxy provider](https://docs.goauthentik.io/add-secure-apps/providers/proxy/), [Caddy](https://docs.goauthentik.io/add-secure-apps/providers/proxy/server_caddy/) |
| `caddy` | `remote-user` | | [basic_auth](https://caddyserver.com/docs/caddyfile/directives/basic_auth) |
| `oauth2-proxy` | `x-user` | `x-email` | [nginx](https://oauth2-proxy.github.io/oauth2-proxy/configuration/integrations/nginx) |

Authentik describes its uid as a hashed identifier and does not promise that it never changes. If
it does, sign in, run `orberad login-proxy seen` and list the new one. What oauth2-proxy puts in the
user value is up to it; `seen` shows it.

## Recipes

In every recipe the proxy removes or overwrites the headers a client sends itself, and its sign-in
covers **the whole host**, `/login` included. Keep it that way: a path the proxy passes on without
asking lets nobody in with these recipes, but do not rely on that after changing them.

Keep the `request_header -...` lines of the Caddy recipes too. The Caddy that the tests ran with
(2.11.9) also removes or replaces those headers by itself; the lines do not depend on that.

The socket in these recipes can be reached by you alone, which is enough when the proxy runs as you. A proxy
that runs as another user needs a directory it can enter and a `group` on the listener; see
"Behind a reverse proxy" in the documentation of orberad.

The tests run these recipes with a real Caddy and nginx on one machine, on plain HTTP and
loopback, with a stand-in for Authelia, Authentik and oauth2-proxy. They have not been run against
the real sign-in servers.

<details>
<summary>Caddy with <code>basic_auth</code></summary>

Make the hash with `caddy hash-password`. Keep the `route` block: it keeps the lines in this order.

```toml
[web]
public_url = "https://agents.example.com"

[[web.listen]]
address = "unix:/home/alice/.local/state/orberad/run/proxy.sock"
trust = "proxy"
identity_headers = ["remote-user"]

[plugins.login-proxy]
preset = "caddy"
```

```
agents.example.com {
	route {
		request_header -Remote-User
		basic_auth {
			alice HASH_FROM_caddy_hash-password
		}
		reverse_proxy unix//home/alice/.local/state/orberad/run/proxy.sock {
			header_up Remote-User {http.auth.user.id}
		}
	}
}
```

</details>

<details>
<summary>Caddy with Authelia</summary>

Keep the `route` block here too.

```toml
[web]
public_url = "https://agents.example.com"

[[web.listen]]
address = "unix:/home/alice/.local/state/orberad/run/proxy.sock"
trust = "proxy"
identity_headers = ["remote-user", "remote-email"]

[plugins.login-proxy]
preset = "authelia"
```

```
agents.example.com {
	route {
		request_header -Remote-User
		request_header -Remote-Email
		forward_auth 127.0.0.1:9091 {
			uri /api/authz/forward-auth
			copy_headers Remote-User Remote-Groups Remote-Email Remote-Name
		}
		reverse_proxy unix//home/alice/.local/state/orberad/run/proxy.sock
	}
}
```

</details>

<details>
<summary>Caddy with Authentik</summary>

```toml
[web]
public_url = "https://agents.example.com"

[[web.listen]]
address = "unix:/home/alice/.local/state/orberad/run/proxy.sock"
trust = "proxy"
identity_headers = ["x-authentik-uid", "x-authentik-username"]

[plugins.login-proxy]
preset = "authentik"
```

```
agents.example.com {
	route {
		request_header -X-Authentik-Uid
		request_header -X-Authentik-Username
		reverse_proxy /outpost.goauthentik.io/* 127.0.0.1:9000
		forward_auth 127.0.0.1:9000 {
			uri /outpost.goauthentik.io/auth/caddy
			copy_headers X-Authentik-Username X-Authentik-Uid
		}
		reverse_proxy unix//home/alice/.local/state/orberad/run/proxy.sock
	}
}
```

</details>

<details>
<summary>nginx with oauth2-proxy</summary>

Run oauth2-proxy with `--set-xauthrequest`. `proxy_set_header` replaces whatever the client sent.

```toml
[web]
public_url = "https://agents.example.com"

[[web.listen]]
address = "unix:/home/alice/.local/state/orberad/run/proxy.sock"
trust = "proxy"
identity_headers = ["x-user", "x-email"]

[plugins.login-proxy]
preset = "oauth2-proxy"
```

```nginx
server {
    listen 443 ssl;
    server_name agents.example.com;
    ssl_certificate /etc/ssl/agents.example.com.pem;
    ssl_certificate_key /etc/ssl/agents.example.com.key;
    client_max_body_size 100m;

    location /oauth2/ {
        proxy_pass http://127.0.0.1:4180;
        proxy_set_header Host $http_host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Auth-Request-Redirect $request_uri;
        proxy_set_header Content-Length "";
        proxy_pass_request_body off;
    }
    location / {
        auth_request /oauth2/auth;
        auth_request_set $user $upstream_http_x_auth_request_user;
        auth_request_set $email $upstream_http_x_auth_request_email;
        error_page 401 = /oauth2/sign_in;

        proxy_pass http://unix:/home/alice/.local/state/orberad/run/proxy.sock;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-User $user;
        proxy_set_header X-Email $email;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_read_timeout 1h;
    }
}
```

</details>

<details>
<summary>nginx with Authelia</summary>

```toml
[web]
public_url = "https://agents.example.com"

[[web.listen]]
address = "unix:/home/alice/.local/state/orberad/run/proxy.sock"
trust = "proxy"
identity_headers = ["remote-user", "remote-email"]

[plugins.login-proxy]
preset = "authelia"
```

```nginx
server {
    listen 443 ssl;
    server_name agents.example.com;
    ssl_certificate /etc/ssl/agents.example.com.pem;
    ssl_certificate_key /etc/ssl/agents.example.com.key;
    client_max_body_size 100m;

    location = /internal/authelia {
        internal;
        proxy_pass http://127.0.0.1:9091/api/authz/auth-request;
        proxy_set_header X-Original-Method $request_method;
        proxy_set_header X-Original-URL https://$http_host$request_uri;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header Content-Length "";
        proxy_pass_request_body off;
    }
    location / {
        auth_request /internal/authelia;
        auth_request_set $user $upstream_http_remote_user;
        auth_request_set $email $upstream_http_remote_email;
        auth_request_set $signin $upstream_http_location;
        error_page 401 =302 $signin;

        proxy_pass http://unix:/home/alice/.local/state/orberad/run/proxy.sock;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header Remote-User $user;
        proxy_set_header Remote-Email $email;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_read_timeout 1h;
    }
}
```

</details>

## Privacy and security

- Stored: the last 10 users the proxy named (user, readable name, time, client address). No header
  value is written to a log.
- A refused sign-in looks the same to the browser whatever the reason, except that a listed user
  on a browser that is not confirmed yet is told so; the reason's code is in the audit log.
- The plugin makes no network request and starts no program.
- On a **unix socket** every process of yours, agents included, can connect and claim any user.
  The proof is only that you can reach the socket, so this method is no stronger than "a process of
  yours says so". Over TCP, the secret and the peer list prove the proxy.
- List the user header in `identity_headers` only on the listener of a proxy that removes the
  client's own copy. A tunnel that passes client headers through (such as `cloudflared` for the
  [login-cloudflare](https://github.com/Vasissualiyp/orberad-login-cloudflare) plugin) needs a listener of its own without these
  names.

More: [what a "kind of browser" is, what confirming and revoking protect, and a server reachable
from the internet](docs/security.md).

## Limits / not verified yet

- **Not tried with a real provider account** and not against a real Authelia, Authentik or
  oauth2-proxy. The recipes were run with a real Caddy and nginx on one machine, with a stand-in
  for the sign-in server.
- Signing out here does not end the session at the proxy. The page then stops signing in by
  itself until you press **Continue with ...** again.
- No groups or roles, no several users mapped to one, one header source, no signed headers.

## Development

```
git clone <this repository> orberad-login-proxy && cd orberad-login-proxy
python -m pip install -e "/path/to/orberad[dev]"   # the base with its test tools
python -m playwright install chromium         # once, for the browser tests
python -m pytest                              # unit, contract, server and browser tests
nix shell nixpkgs#caddy nixpkgs#nginx -c python -m pytest tests/e2e/test_recipes.py
ruff format --check . && ruff check .
orberad plugin check .
```

Neither `PYTHONPATH` nor installing the plugin is needed: pytest puts `src/` on the path, and the
servers that the tests start load the plugin through `[plugins] paths`. The tests beside
login-oidc need its source: a clone beside this one, as `orberad-login-oidc`, or its path in
`ORBERAD_LOGIN_OIDC_TREE`; without it they are skipped and say so. The recipe tests skip without
`caddy` and `nginx` on `PATH`. `tests/fakeproxy.py` and `tests/fakeauth.py` also run as programs for trying it by hand.

## Licence

AGPL-3.0-or-later, see [LICENSE](LICENSE).
