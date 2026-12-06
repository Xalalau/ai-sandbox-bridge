# Endpoint firewall

Sandbox Bridge exposes a powerful execution environment. For a private ChatGPT deployment, put a web application firewall (WAF) in front of the OAuth gateway and block direct access to the origin. The WAF reduces exposure; the gateway still authenticates the user and verifies OAuth access tokens.

## Cloudflare example

1. Proxy the MCP hostname through Cloudflare. Enable Full (strict) TLS.
2. Create an account-level [custom IP list](https://developers.cloudflare.com/waf/tools/lists/) named `openai_connectors`. Populate it with the IPv4 and IPv6 CIDRs from the official [ChatGPT connectors JSON](https://openai.com/chatgpt-connectors.json). [OpenAI's egress documentation](https://developers.openai.com/api/docs/guides/ip-addresses) explains the feed; refresh it regularly.
   To prepare a one-column CSV of the published ranges:

   ```sh
   curl -fsSL https://openai.com/chatgpt-connectors.json |
     jq -r '.prefixes[] | .ipv4Prefix // .ipv6Prefix' > openai-connectors.csv
   ```

3. Create a WAF custom rule with action **Block**. Replace `sandbox.example.com` and the example country set `{"US" "CA"}` with your MCP hostname and permitted browser-login countries.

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

This example is scoped to the MCP hostname and the gateway v0.5.0 routes used by this stack. It rejects other paths and methods, and does not require a bearer token at the edge for the initial MCP authentication challenge. The gateway validates tokens before forwarding MCP requests. Discovery documents remain public because they contain public metadata and verification keys, not credentials.

Browser authorization and login are restricted by country, while ChatGPT backend traffic is restricted by IP regardless of country. GeoIP is not authentication; users may need an additional trusted VPN or IP allowlist. For an external OIDC provider, explicitly allow the required provider login and callback routes with their correct methods. Only allow WebAuthn/settings routes if used.

### User-Agent filtering

Do not treat `openai-mcp/`, `openai-connectors-oauth/` or generic Python/aiohttp User-Agent strings as trusted identities. They are easily spoofed and can change. The IP list replaces those exceptions, including the broad Python exception. Other authorized MCP clients need their own verified egress ranges and compatible OAuth flow; this example is not a universal MCP policy.

For stronger client authentication, consider [OpenAI-managed mTLS](https://developers.openai.com/plugins/build/auth#mutual-tls-mtls) at the TLS terminator, validating the documented CA chain, client certificate purpose and SAN. Apply it to machine routes without requiring a client certificate from the user's login browser. A Cloudflare-to-origin client certificate is a different trust boundary and does not authenticate ChatGPT.

## Additional protection

- Prevent origin bypass: use a private Cloudflare Tunnel or restrict origin ingress to Cloudflare's network and configure [Authenticated Origin Pulls](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/) with a dedicated certificate where possible. Allow only the reverse proxy to access the gateway port.
- Never expose the daemon REST API, FastMCP listener, or MinIO to the internet. Apply separate rules to any preview hostname.
- Enable [URL normalization](https://developers.cloudflare.com/rules/normalization/) for incoming requests and the origin. Keep path interpretation consistent across the proxy and gateway.
- Apply [rate limits](https://developers.cloudflare.com/waf/rate-limiting-rules/) to login, authorization, registration and token endpoints. Start with conservative limits for your expected traffic and avoid browser challenges on machine endpoints. The gateway also has rate limits and login lockout.
- Keep managed WAF protections enabled, avoid caching OAuth/MCP responses, and never log passwords or bearer tokens.
- Prefer a VPN or narrowly scoped IP allowlist for administration. Use a strong unique OAuth password; revoke unused clients and rotate exposed credentials.

## Validate before enforcing

Review the expression in Cloudflare, and use a staging hostname or logging mode where supported. Test a new connector registration, discovery, interactive login, token exchange, tool discovery, an authenticated tool call and token refresh. Test that unapproved paths, methods, browser countries and machine IPs are blocked. Verify that unauthenticated MCP requests from an approved machine receive an OAuth challenge rather than access.

Check the security events for legitimate calls that were denied. Adjust the country set or verified IP list if needed; do not create a blanket User-Agent bypass. Keep the IP feed updated and retain a rollback path. The rule is an example, not an automatically installed or live-validated firewall configuration.
