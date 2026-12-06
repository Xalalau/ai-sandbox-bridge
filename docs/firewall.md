# Endpoint firewall

Protect your public MCP endpoint with a Cloudflare WAF. Keep OAuth enabled: the firewall reduces exposure, but it does not authenticate a particular ChatGPT user or workspace.

This setup allows browser login from selected countries, MCP and OAuth back-channel traffic from official ChatGPT connector IPs, and public OAuth discovery documents. All other paths and methods are blocked.

## 1. Configure DNS and TLS

In the [Cloudflare dashboard](https://dash.cloudflare.com/), select your domain.

- Under **DNS > Records**, create a record for your MCP hostname (example: `sandbox.example.com`). Enable **Proxied** (orange cloud).
- Under **SSL/TLS > Overview**, use **Full (strict)** with a valid certificate at the reverse proxy.
- Forward HTTPS traffic to the OAuth gateway's published port (default `8112`). Keep FastMCP, Sandboxd REST and MinIO private.

Restrict direct access to the origin as described in step 5.

## 2. Import the official ChatGPT IP ranges

Download the [official connector IP feed](https://openai.com/chatgpt-connectors.json). On a machine with curl and jq:

```sh
curl -fsSL https://openai.com/chatgpt-connectors.json -o openai-connectors.json
jq -er '.prefixes | select(length > 0) | .[] | (.ipv4Prefix // .ipv6Prefix)' \
  openai-connectors.json > openai-connectors.csv
wc -l openai-connectors.csv
```

Check that the CSV is nonempty and contains one IP address or CIDR per line. Do not import an empty or failed download. See [OpenAI's IP egress documentation](https://developers.openai.com/api/docs/guides/ip-addresses).

In Cloudflare, return to the **account** level (not the domain):

1. Open **Manage Account > Configurations > Lists** (also shown as **Settings > Lists**).
2. Select **Create new list**.
3. Enter the following values:

   | Field | Value |
   |---|---|
   | Name | `openai_connectors` |
   | Content type | IP |
   | Description | Official ChatGPT connector egress IP ranges |

4. Select **Create**, then **Add items > Upload CSV**.
5. Select `openai-connectors.csv`, review the entries and select **Add to list**.

The Free plan supports one custom IP list per account with up to 10,000 entries. The name must match `$openai_connectors` in the rule below. See [list setup](https://developers.cloudflare.com/waf/tools/lists/create-dashboard/) and [plan limits](https://developers.cloudflare.com/waf/tools/lists/#availability).

## 3. Create the endpoint firewall rule

1. Select your domain, then go to **Security > Security rules** (older dashboard: **Security > WAF > Custom rules**).
2. Select **Create rule > Custom rules**, or edit your existing endpoint protection rule.
3. Name it `AI Sandbox Bridge - Endpoint Protection`.
4. Under **When incoming requests match**, select **Edit expression** and paste the expression below.
5. Replace `sandbox.example.com` with your MCP hostname. Replace `{"US" "CA"}` with the countries where you actually log in, using ISO country codes. For one country, a set such as `{"DE"}` also works.
6. Under **Then take action**, choose **Block**. Deploy the rule after checking the expression. Save your previous rule for rollback, but do not keep conflicting rules active.

```text
(http.host eq "sandbox.example.com" and not (
  (
    ip.src.country in {"US" "CA"}
    and (
      (
        http.request.method eq "GET"
        and http.request.uri.path in {
          "/.auth/login" "/.auth/logout" "/.auth/settings"
          "/.idp/auth"
        }
      )
      or (
        http.request.method in {"GET" "POST"}
        and starts_with(http.request.uri.path, "/.idp/auth/")
      )
      or (
        http.request.method eq "POST"
        and http.request.uri.path in {
          "/.auth/login"
          "/.auth/webauthn/login/begin"
          "/.auth/webauthn/login/finish"
          "/.auth/webauthn/register/begin"
          "/.auth/webauthn/register/finish"
          "/.auth/settings/password"
          "/.auth/settings/credentials/delete"
          "/.auth/settings/clients/revoke"
          "/.auth/settings/clients/grants/revoke"
          "/.auth/settings/clients/revoke-all"
        }
      )
    )
  )
  or (
    http.request.method eq "GET"
    and http.request.uri.path in {
      "/.well-known/oauth-protected-resource"
      "/.well-known/oauth-authorization-server"
      "/.well-known/openid-configuration"
      "/.well-known/jwks.json"
    }
  )
  or (
    ip.src in $openai_connectors
    and (
      (
        http.request.uri.path eq "/"
        and http.request.method in {"GET" "POST" "DELETE"}
      )
      or (
        http.request.method eq "POST"
        and http.request.uri.path in {
          "/.idp/register" "/.idp/token"
          "/.idp/revoke" "/.idp/introspect"
        }
      )
    )
  )
))
```

### What the rule permits

| Traffic | Conditions |
|---|---|
| Browser login, consent and settings | Approved country, allowed route and method |
| MCP root endpoint | Official connector IP, GET/POST/DELETE |
| Token, registration, revocation and introspection | Official connector IP, POST |
| OAuth discovery and JWKS | GET, any source |
| Everything else on the MCP hostname | Block (HTTP 403) |

The rule is specific to the root-mounted MCP endpoint and OAuth gateway v0.5.0 used by this stack. It permits the initial unauthenticated MCP challenge; the gateway must still validate access tokens before forwarding requests. Discovery documents are intentionally public.

Country filtering is applied to interactive browser routes, not to ChatGPT servers. If you use an external OIDC provider, add its required login and callback paths with the correct methods. Remove WebAuthn/settings routes if you do not use them. Other MCP clients need their own verified egress ranges and compatible OAuth flow.

Do not grant a bypass based on User-Agent: strings such as `openai-mcp/`, `openai-connectors-oauth/` and generic Python/aiohttp can be forged. Avoid blanket Allow/Skip rules that bypass other security controls.

See [Cloudflare custom rules](https://developers.cloudflare.com/waf/custom-rules/create-dashboard/).

## 4. Add login rate limiting

In the domain's **Security > Security rules**, select **Create rule > Rate limiting rules**. Name the rule `AI Sandbox Bridge - Login Rate Limit`.

Use the expression supported by your plan:

**Free** — path only; applies to the matching path across the entire zone, including GET and POST:

```text
(http.request.uri.path eq "/.auth/login")
```

**Pro** — hostname and path, including GET and POST:

```text
(http.host eq "sandbox.example.com"
 and http.request.uri.path eq "/.auth/login")
```

**Business and Enterprise** — hostname, path and method:

```text
(http.host eq "sandbox.example.com"
 and http.request.uri.path eq "/.auth/login"
 and http.request.method eq "POST")
```

Set these initial values:

| Field | Value |
|---|---|
| Counting characteristic | IP |
| Requests | 5 |
| Period | 10 seconds |
| Action | Block |
| Duration | 10 seconds |

Select **Deploy**. Adjust thresholds for your legitimate traffic and shared IPs. On plans that count GET requests as well, normal page visits also count. If the Free rule would affect an unrelated application using the same login path, rely on the gateway's existing login rate limit and lockout instead.

The gateway already has per-IP rate limiting and login lockout. Do not use browser challenges on MCP or OAuth back-channel routes. Avoid a global rate limit on MCP requests from shared connector IPs.

See [rate limiting setup](https://developers.cloudflare.com/waf/rate-limiting-rules/create-zone-dashboard/) and [available fields and periods by plan](https://developers.cloudflare.com/waf/rate-limiting-rules/#availability).

## 5. Prevent origin bypass

A WAF cannot protect requests sent directly to an exposed origin.

- Prefer a private Cloudflare Tunnel, or restrict origin ingress to [Cloudflare's published proxy IP ranges](https://www.cloudflare.com/ips/). Preserve required management access and consider other applications sharing the reverse proxy.
- Configure [Authenticated Origin Pulls](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/) at Cloudflare and validate the client certificate at the reverse proxy. Prefer a dedicated certificate when available.
- Allow only the reverse proxy to reach the gateway port. Do not publish FastMCP, the daemon REST API or MinIO to the internet.
- Enable [URL normalization](https://developers.cloudflare.com/rules/normalization/) both at the edge and toward the origin. Disable caching for the MCP hostname and keep the managed WAF enabled where available.
- Protect preview hostnames separately. Never log access tokens, passwords or authorization headers.

For advanced client authentication, consider [OpenAI-managed mTLS](https://developers.openai.com/plugins/build/auth#mutual-tls-mtls). This is distinct from Cloudflare-to-origin mTLS and needs a compatible TLS terminator and machine-route policy. It must not require a ChatGPT client certificate from the user's login browser. IP allowlisting and GeoIP alone are not authentication.

## 6. Verify the protection

Test from a normal internet connection that is **not** in the connector IP list. Replace the example hostname:

```sh
BASE=https://sandbox.example.com

probe() {
  curl -sS --max-time 15 -o /dev/null \
    -w 'HTTP %{http_code}\n' \
    -X "$1" -A "$3" "$BASE$2"
}

probe POST / 'Firewall-validation/1.0'
probe POST / 'openai-mcp/1.0'
probe POST / 'Python/3.12 aiohttp/3.11'
probe POST /.idp/token 'Firewall-validation/1.0'
probe GET /firewall-validation-nonexistent 'Firewall-validation/1.0'
probe GET /.well-known/oauth-protected-resource 'Firewall-validation/1.0'
probe GET /.well-known/oauth-authorization-server 'Firewall-validation/1.0'
probe GET /.well-known/jwks.json 'Firewall-validation/1.0'
probe GET /.auth/login 'Mozilla/5.0'
probe POST /.well-known/oauth-protected-resource 'Firewall-validation/1.0'
```

Expected responses:

| Test | HTTP |
|---|---|
| External MCP request, including forged OpenAI/Python User-Agents | 403 |
| External token request or unapproved path | 403 |
| GET OAuth discovery and JWKS | 200 |
| Login from an approved country | 200 |
| Login from an unapproved country | 403 |
| POST to a discovery document | 403 |

Then open ChatGPT and call a harmless tool such as `sandbox_capacity`. Verify successful tool discovery and execution. Test a fresh OAuth registration, interactive consent, token exchange and refresh separately.

In Cloudflare, open **Security > Events** (or the security analytics/events view). Filter by the MCP hostname and rule name. Check the action, source IP, country, path and Ray ID. A 403 response alone does not identify which security rule blocked the request.

The reference deployment passed the MCP tool call and ten external HTTP probes. Cross-country login denial, a fresh OAuth flow, rate limiting and direct-origin protection still require separate validation on your deployment. Do not interpret these checks as a complete security audit.

## 7. Keep the IP list current

Download the official feed regularly. Compare the new list with the last known-good set, validate the CIDRs, and replace the list contents without an empty intermediate state. Uploading another CSV through the dashboard adds or updates entries; it does **not** remove obsolete IPs. Delete removed entries explicitly, or use the [Cloudflare Lists API](https://developers.cloudflare.com/waf/tools/lists/lists-api/endpoints/) to replace all items and verify completion. Use a narrowly scoped API token, keep it secret, and retain a rollback copy.

If legitimate requests stop working, check security events and refresh the connector IP list before loosening the policy. Never restore a generic User-Agent bypass.
