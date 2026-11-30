# 06 ALPN negotiation

## Purpose

Observe which application protocol the lab server selects during CertHub's TLS handshake, for four different sets of offers: HTTP/2 and HTTP/1.1, HTTP/1.1 only, no offers (the default), and a protocol the server doesn't support.

ALPN (Application-Layer Protocol Negotiation) happens inside the TLS handshake. CertHub records the selected protocol but never sends an HTTP request to the target.

## Setup

Follow the [lab setup guide](../README.md) to generate certificates, set `CERTHUB_LAB_PFX_PASSWORD` and configure custom-root trust for the lab CA. Run commands from the repository root.

Use the standard server, without the expired or mTLS overrides:

```bash
docker compose -f lab/compose.yaml up --build -d
```

There are two connections here. curl talks to the API at `https://localhost:7297`, and the probe talks to the lab at `localhost:8443`. curl options such as `--http1.1` only affect the first one. The probe's offers come from `TlsProbe:ApplicationProtocols`.

## 1. Offer HTTP/2 and HTTP/1.1

```bash
dotnet user-secrets set "TlsProbe:ApplicationProtocols:0" "h2" --project src/CertHub.Api
dotnet user-secrets set "TlsProbe:ApplicationProtocols:1" "http/1.1" --project src/CertHub.Api
```

Start or restart the API after each configuration change:

```bash
dotnet run --project src/CertHub.Api/CertHub.Api.csproj --launch-profile https
```

From another terminal:

```bash
curl --silent --show-error --noproxy '*' \
  https://localhost:7297/diagnostics/tls \
  -H 'Content-Type: application/json' \
  -d '{"hostname":"localhost","port":8443}' \
  -w '\nHTTP status: %{http_code}\n'
```

## 2. Offer HTTP/1.1 only

```bash
dotnet user-secrets set "TlsProbe:ApplicationProtocols:0" "http/1.1" --project src/CertHub.Api
dotnet user-secrets remove "TlsProbe:ApplicationProtocols:1" --project src/CertHub.Api
```

Restart the API and repeat the request. This removes `h2` from the offer entirely rather than just changing its position.

## 3. Restore the default (no offers)

```bash
dotnet user-secrets remove "TlsProbe:ApplicationProtocols:0" --project src/CertHub.Api
```

Restart and repeat. TLS succeeds and `connection.applicationProtocol` is `null`, because no protocol was negotiated.

## 4. Offer an unsupported protocol

```bash
dotnet user-secrets set "TlsProbe:ApplicationProtocols:0" "juha" --project src/CertHub.Api
```

`juha` passes CertHub's configuration rules, but the lab server doesn't support it. Restart and repeat. This tests a negotiation failure, not a configuration error.

Then remove the offer, restart and repeat once more to confirm recovery:

```bash
dotnet user-secrets remove "TlsProbe:ApplicationProtocols:0" --project src/CertHub.Api
```

## Evidence

### Successful negotiation: 13 November 2026

All three reports returned HTTP `200` with every stage `Passed`. Times are UTC.

| Offers | Attempted at | TLS | Application protocol | TCP-stage duration |
|---|---|---|---|---|
| `h2`, `http/1.1` | `2026-11-13T10:02:23.98853+00:00` | `Tls12` | `h2` | `00:00:00.0044646` |
| `http/1.1` | `2026-11-13T10:05:58.462302+00:00` | `Tls12` | `http/1.1` | `00:00:00.0046051` |
| None | `2026-11-13T10:07:12.893688+00:00` | `Tls12` | `null` | `00:00:00.0043225` |

Common to all three:

- Connected address `127.0.0.1`, cipher `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`
- Server `CN=localhost`, issued by `CN=CertHub Lab Root CA`, valid `2026-11-10T09:52:05+00:00` to `2027-02-08T09:57:05+00:00`
- Server fingerprint `C4FC2F0146E531CE98A6B6B4C4164D46CE5EFEF9A918438ADB49B52A789C8905`, DNS SAN `localhost`, no IP SANs
- `CustomRoots` trust, ID `certhub-lab`, root fingerprint `59F582D34ED85989AFA861D336C80E7292C2E5F0587E4822546E6AB31749D0FC`
- Chain: leaf then lab root, both with empty status arrays, and an empty overall status
- The usual IPv6 finding: `::1 - ConnectionRefused: Connection refused`

A client certificate from the mTLS scenario was still configured during these runs (`CN=CertHub Lab Client`, fingerprint `AB94EF90452BAE944A31B205E5B6530A98A6B1183079DFD2A01E42B9EEB69423`). The standard server doesn't request one, so it had no effect, and you don't need one for this scenario.

### No shared protocol, with recovery: 23 November 2026

Both responses returned HTTP `200`:

| | Offer `juha` | No offers (recovery) |
|---|---|---|
| Attempted at | `2026-11-23T07:49:19.412109+00:00` | `2026-11-23T07:52:20.162045+00:00` |
| DNS resolution | `Passed` | `Passed` |
| TCP connection | `Passed` | `Passed` |
| TLS authentication | `Failed` | `Passed` |
| Certificate validation | `NotEvaluated` | `Passed` |
| Connected address | `127.0.0.1` | `127.0.0.1` |
| TCP-stage duration | `00:00:00.0045711` | `00:00:00.0045814` |
| TLS protocol | `null` | `Tls12` |
| Cipher suite | `null` | `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` |
| Application protocol | `null` | `null` |
| Server certificate | `null` | `CN=localhost`, fingerprint `C4FC…8905` |
| Server chain | Empty | Leaf then lab root |

The failure finding:

```json
{
  "code": "TLS_AUTHENTICATION_FAILED",
  "message": "AuthenticationException: Authentication failed, see inner exception. --> SslException: Fatal alert"
}
```

The handshake failed before the server certificate was validated, so there's no certificate or chain in the report. The message shows the inner `SslException` and the fatal alert, though not which alert. Since the only change was the unsupported offer, an ALPN mismatch is the cause; the specification calls for a `no_application_protocol` alert in this case (see below).

After removing the offer, TLS passed again with the same certificate, root and trust settings, and the IPv6 finding was the only one left.

An earlier run of the same failure on 13 November, before exception types were added to messages, recorded only `Authentication failed, see inner exception.` The 23 November run shows the improvement.

## How protocol selection works

The client lists the protocols it supports, in preference order. The server picks one it also supports, usually by its own preference, so the client's order isn't a guarantee. Here the server chose `h2` when offered both.

If the client sends no ALPN extension, or the server doesn't do ALPN, TLS can still succeed with no protocol selected, as in step 3.

If the server supports ALPN but none of the offered protocols, [RFC 7301 section 3.2](https://www.rfc-editor.org/rfc/rfc7301.html#section-3.2) requires a fatal `no_application_protocol` alert, and the server must not pick a protocol the client didn't offer. That's a TLS authentication failure, not a certificate problem. Other platforms may word the error differently or reach certificate validation before failing.

## Automated test

`ProbeAsync_WithNoSharedApplicationProtocol_ReturnsTlsFailure` runs an in-process server that supports only `h2`, with the probe offering only `juha`. It checks that DNS and TCP pass, TLS authentication fails, the application protocol is `null`, and there is exactly one `TLS_AUTHENTICATION_FAILED` finding whose message starts with `AuthenticationException: `. It doesn't depend on platform-specific wording or on when certificate validation happens.

The test server explicitly allows the expected `AuthenticationException` on its side, so the rejection doesn't resurface during disposal. Other tests still surface unexpected server-side failures.

## Cleanup

Steps 3 and 4 remove the offers this scenario adds. Restart the API to return to the default.

Stop the API with Ctrl+C, then stop the server while the lab password is still set:

```bash
docker compose -f lab/compose.yaml down
```

For the trust and client-certificate settings from other scenarios, see the [API guide](../../docs/api/tls-diagnostics.md) and the [lab setup guide](../README.md).
