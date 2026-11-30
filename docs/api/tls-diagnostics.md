# TLS diagnostics API

`POST /diagnostics/tls` runs a TLS diagnostic against an allowed hostname and port. It reports DNS resolution, TCP connection, TLS authentication and certificate validation as separate outcomes, and keeps the evidence collected before any failure.

The probe always enforces server certificate validation and sends no HTTP request or other application data to the target. Trust, client certificates and ALPN offers are operator configuration, not request fields.

## Run locally

From the repository root:

```bash
dotnet dev-certs https --trust
dotnet run --project src/CertHub.Api/CertHub.Api.csproj --launch-profile https
```

The API listens on `https://localhost:7297` and `http://localhost:5129`. The development certificate secures requests to the API only; it has no effect on what the probe trusts.

Development configuration allows `localhost:8443`, which is the Docker lab server. Start it with:

```bash
docker compose -f lab/compose.yaml up --build -d
```

Compose needs the `CERTHUB_LAB_PFX_PASSWORD` environment variable. The [lab setup guide](../../lab/README.md) covers certificate generation and the password.

## Request

```bash
curl --silent --show-error --include \
  https://localhost:7297/diagnostics/tls \
  -H 'Content-Type: application/json' \
  -d '{"hostname":"localhost","port":8443}'
```

| Field | Rules |
|---|---|
| `hostname` | Required ASCII hostname, up to 253 characters. Each dot-separated label is 1–63 characters, starts and ends with a letter or digit, and otherwise contains letters, digits or hyphens. |
| `port` | Integer from 1 to 65535. |

Single-label names such as `localhost` are accepted. IP literals, all-numeric names, trailing dots, underscores, whitespace, schemes, paths, embedded ports and Unicode hostnames are rejected.

After syntax validation, the hostname and port must match an entry in the allowlist. Hostnames match case-insensitively and ports match exactly. Wildcards are not supported.

## Responses

### 200 OK: diagnostic report

A `200` means the API produced a report. The target itself may have failed at any stage, so read the outcomes and findings.

Example from the lab server under system trust, where the lab CA isn't trusted. Certificate validation and TLS authentication fail, but the certificate and chain are still reported:

```json
{
  "hostname": "localhost",
  "port": 8443,
  "attemptedAt": "2026-10-20T03:44:56.287209+00:00",
  "dnsResolution": "Passed",
  "tcpConnection": "Passed",
  "tlsAuthentication": "Failed",
  "certificateValidation": "Failed",
  "connection": {
    "remoteIpAddress": "127.0.0.1",
    "tcpConnectDuration": "00:00:00.0015316",
    "tlsProtocol": null,
    "cipherSuite": null,
    "applicationProtocol": null
  },
  "certificate": {
    "subject": "CN=localhost",
    "issuer": "CN=CertHub Lab Root CA",
    "notBefore": "2026-10-07T04:38:12+00:00",
    "notAfter": "2027-01-05T04:38:12+00:00",
    "sha256Fingerprint": "80E68459EEE4DC63E177B92F7F45FFA518B3FC9A6F99493FE3EACC29AA65C421",
    "dnsNames": [
      "localhost"
    ],
    "ipAddresses": []
  },
  "serverCertificateChain": [
    {
      "certificate": {
        "subject": "CN=localhost",
        "issuer": "CN=CertHub Lab Root CA",
        "notBefore": "2026-10-07T04:38:12+00:00",
        "notAfter": "2027-01-05T04:38:12+00:00",
        "sha256Fingerprint": "80E68459EEE4DC63E177B92F7F45FFA518B3FC9A6F99493FE3EACC29AA65C421",
        "dnsNames": [
          "localhost"
        ],
        "ipAddresses": []
      },
      "statusCodes": [
        "PartialChain"
      ]
    }
  ],
  "serverChainStatusCodes": [
    "PartialChain"
  ],
  "configuredClientCertificate": null,
  "trustContext": {
    "mode": "System",
    "configurationId": "system",
    "rootSha256Fingerprints": [],
    "evaluationTime": "2026-10-20T03:44:56.287209+00:00"
  },
  "findings": [
    {
      "code": "TCP_CONNECTION_FAILED",
      "message": "::1 - ConnectionRefused: Connection refused"
    },
    {
      "code": "CERT_CHAIN_INVALID",
      "message": "Chain validation failed under the configured policy. [PartialChain: One or more certificates required to validate this certificate cannot be found.]"
    },
    {
      "code": "TLS_AUTHENTICATION_FAILED",
      "message": "The remote certificate was rejected by the provided RemoteCertificateValidationCallback."
    }
  ]
}
```

This example was captured before TLS failure messages included exception type names (see [TLS failure messages](#tls-authentication-failure-details) for the current format).

Outcomes are `Passed`, `Failed` or `NotEvaluated`. A stage is `NotEvaluated` when an earlier stage stopped the connection before reaching it.

`certificate` is `null` when no certificate was received. `tlsProtocol`, `cipherSuite` and `applicationProtocol` are filled in only after TLS authentication succeeds.

The `TCP_CONNECTION_FAILED` finding above is from the IPv6 attempt (`::1`). The TCP stage still passed because the IPv4 attempt connected. `tcpConnectDuration` covers the whole TCP stage, including earlier failed attempts.

Use finding codes for programmatic decisions. Messages carry the platform's wording, which varies by operating system. The [diagnostic report design](../architecture/diagnostic-report.md) describes the report model.

<a id="tls-authentication-failure-details"></a>

### TLS failure messages

`TLS_AUTHENTICATION_FAILED` (from an `AuthenticationException`) and `TLS_CONNECTION_FAILED` (from an `IOException`) both record the exception and its `InnerException` chain, outermost first. Each entry is `TypeName: Message`, joined with ` --> `:

```text
AuthenticationException: Authentication failed, see inner exception. --> SslException: Fatal alert
```

The chain is capped at ten exceptions. If more remain, ` --> [Further inner exceptions omitted]` is appended. The cap limits depth only; individual messages aren't truncated. `AggregateException` branches aren't expanded.

No stack traces are included and message text isn't changed or redacted. Exception types and wording depend on the operating system and TLS provider, so CertHub doesn't parse them to infer causes. Treat the message as supporting detail and the finding code as the contract.

### Negotiated application protocol (ALPN)

With ALPN offers configured, `connection.applicationProtocol` records the protocol the server selected:

```json
{
  "tlsAuthentication": "Passed",
  "connection": {
    "remoteIpAddress": "127.0.0.1",
    "tcpConnectDuration": "00:00:00.0010000",
    "tlsProtocol": "Tls12",
    "cipherSuite": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "applicationProtocol": "h2"
  }
}
```

The value is `null` when the probe offers no protocols, the server doesn't negotiate ALPN, or TLS authentication fails. Check the outcomes and findings to tell these apart.

ALPN selection happens inside the TLS handshake. A value of `h2` means the server agreed to HTTP/2; CertHub doesn't send an HTTP request to confirm it.

### Subject Alternative Names

`certificate` and `configuredClientCertificate` both include:

| Property | Contents |
|---|---|
| `dnsNames` | DNS entries from the SAN extension |
| `ipAddresses` | IPv4 and IPv6 entries from the SAN extension, as strings |

```json
{
  "dnsNames": ["localhost", "api.example.test"],
  "ipAddresses": ["127.0.0.1", "::1"]
}
```

A missing entry type, or a certificate with no SAN extension, gives `[]`. Other SAN types (URI, email) aren't exposed. Values are recorded as the platform parses them, in their original order, without lowercasing or deduplication. The subject CN is never substituted for a missing DNS SAN.

SANs are reported even when validation fails. A request for `localhost` against the wrong certificate can return `dnsNames: ["wrong-host.example"]` alongside `CERT_HOSTNAME_MISMATCH`, which shows what the server actually presented.

### Server certificate chain

| Property | Contents |
|---|---|
| `serverCertificateChain` | The chain built by the platform, leaf first. Each element has a `certificate` summary and a `statusCodes` array. An incomplete chain stops before the root. |
| `serverChainStatusCodes` | Overall chain status codes from the platform |

Status codes are `X509ChainStatusFlags` names such as `NotTimeValid` or `PartialChain`, and can differ between platforms. Descriptions are in the `CERT_CHAIN_INVALID` finding.

For an expired leaf under a trusted root, `NotTimeValid` appears on the leaf and in `serverChainStatusCodes`, and the root's status array is empty. The chain is still reported after the certificate is rejected.

The chain is copied during the validation callback. It is the chain the platform built under the configured trust policy, so it can include certificates from local stores or configured custom roots, not only what the server sent. Automatic issuer downloads are disabled.

Both arrays are `[]` when no chain was captured, for example after a DNS or TCP failure. An empty status array on its own doesn't mean validation passed, since hostname checks aren't part of chain status. Read it together with `certificateValidation`.

### Configured client certificate

`configuredClientCertificate` describes the client PFX the probe loaded, using the same shape as `certificate`:

```json
{
  "configuredClientCertificate": {
    "subject": "CN=CertHub Lab Client",
    "issuer": "CN=CertHub Lab Root CA",
    "notBefore": "2026-11-10T09:52:05+00:00",
    "notAfter": "2027-02-08T09:57:05+00:00",
    "sha256Fingerprint": "AB94EF90452BAE944A31B205E5B6530A98A6B1183079DFD2A01E42B9EEB69423",
    "dnsNames": [],
    "ipAddresses": []
  }
}
```

It is `null` when no client certificate is configured. It's captured before any networking, so it appears in every report, including DNS, TCP and TLS failures. File paths, passwords and key material are never included. If the PFX can't be loaded, the request fails with a configuration error rather than returning a report.

### Client authentication and mTLS

`certificateValidation` and `certificate` always describe the server certificate, validated the same way whether or not a client certificate is configured.

`tlsAuthentication: Passed` means `AuthenticateAsClientAsync` completed on the probe's side. It does not show that the server accepted the client certificate. Depending on the protocol and server, a missing or untrusted client certificate may only be rejected after the handshake, on the first application request. Because CertHub sends no application data, it doesn't see that rejection. The [mTLS lab scenario](../../lab/scenarios/05-mutual-tls.md) shows this: the probe reports `Passed` with and without a client certificate, while a direct curl request without one gets an empty reply.

The integration tests confirm presentation and acceptance by observing the test server directly. Surfacing server-side acceptance in the report is on the roadmap.

### Certificate validity findings

When a server certificate is available, its dates are compared with `trustContext.evaluationTime`, which is also the chain policy's verification time.

| Finding code | Condition | Message |
|---|---|---|
| `CERT_EXPIRED` | Evaluation time is after `notAfter` | The server certificate has expired. |
| `CERT_NOT_YET_VALID` | Evaluation time is before `notBefore` | The server certificate is not yet valid. |

The boundaries are inclusive, so a certificate at exactly `notBefore` or `notAfter` is valid. These findings cover the server certificate only, not the rest of the chain.

They add a clear explanation without changing the validation decision. An expired server certificate produces `CERT_EXPIRED`, a `CERT_CHAIN_INVALID` finding containing `NotTimeValid`, and `TLS_AUTHENTICATION_FAILED`. Clients can tell expired from not-yet-valid without parsing platform messages.

### 400 Bad Request

Invalid fields return a validation problem. For an empty hostname and port `0`:

```json
{
  "type": "https://tools.ietf.org/html/rfc9110#section-15.5.1",
  "title": "One or more validation errors occurred.",
  "status": 400,
  "errors": {
    "Hostname": ["Hostname cannot be empty"],
    "Port": ["Port must be between 1 and 65535."]
  }
}
```

A valid target that isn't on the allowlist also returns `400`, with this `errors` object:

```json
{
  "Target": ["The requested hostname and port are not allowed."]
}
```

Rejected requests never reach the probe.

## Target allowlist

```json
{
  "DiagnosticTargets": {
    "AllowedTargets": [
      {
        "Hostname": "localhost",
        "Port": 8443
      }
    ]
  }
}
```

The base configuration has an empty allowlist, so all targets are denied. Development allows `localhost:8443`. Allowing a target doesn't make its certificate trusted; trust is configured separately.

## Trust and timeout configuration

The probe reads the `TlsProbe` section. Trust defaults to `System` and the timeout to ten seconds; the timeout must be greater than zero and at most sixty seconds.

### Local lab settings with User Secrets

Keep machine-specific paths in User Secrets rather than in the tracked `appsettings.Development.json`. The API project already has a `UserSecretsId`, so there's no need to run `dotnet user-secrets init`. User Secrets aren't encrypted and are for development only.

From the repository root:

```bash
dotnet user-secrets set "TlsProbe:TrustMode" "CustomRoots" --project src/CertHub.Api
dotnet user-secrets set "TlsProbe:TrustConfigurationId" "certhub-lab" --project src/CertHub.Api
dotnet user-secrets set "TlsProbe:RootCertificatePaths:0" \
  "$(pwd)/lab/certificates/generated/certhub-lab-root-ca.cert.pem" \
  --project src/CertHub.Api
```

User Secrets load in Development after the appsettings files; environment variables and command-line arguments still override them. Restart the API after changing settings, then check that the report shows `trustContext.mode` as `CustomRoots` and `configurationId` as `certhub-lab`.

### Custom-root rules

Custom-root mode needs a configuration ID other than `system` and at least one certificate path. Every file must load. PEM and DER certificates are accepted, with no private key needed. Relative paths resolve against the process working directory.

In custom-root mode, only the configured roots are trusted. In system mode, `rootSha256Fingerprints` is empty because the operating system's roots aren't listed.

Revocation checking and automatic issuer downloads are disabled. A `Passed` result means the certificate was accepted under this policy.

One timeout covers all network stages and starts after the client PFX is loaded. Timeouts produce a report with a timeout finding. Caller cancellation propagates instead of being reported as a target failure. Configuration errors and unexpected exceptions don't produce reports, and there's no dedicated error response for them yet.

### ALPN offers

`TlsProbe:ApplicationProtocols` is an ordered list of protocol identifiers to offer, in preference order. The default `[]` offers none.

```json
{
  "TlsProbe": {
    "ApplicationProtocols": ["h2", "http/1.1"]
  }
}
```

The server decides which protocol to select. Entries must be non-empty printable ASCII (characters 32–126), at most 255 characters each, with no duplicates. Comparison is case-sensitive, so `h2` and `H2` are different. Entries aren't trimmed or reordered. Invalid settings throw `InvalidOperationException` before any networking. Restart the API after changes.

### Client PFX

| Option | Meaning |
|---|---|
| `TlsProbe:ClientCertificatePath` | Path to a PFX file. Unset means no client certificate. Empty or whitespace values are rejected. Relative paths resolve against the working directory. |
| `TlsProbe:ClientCertificatePassword` | PFX password. Empty or unset works for a passwordless PFX. Setting a password without a path is rejected. |

The PFX must contain a private key. It's loaded before networking, and a missing file, wrong password or missing key fails as a configuration error. The probe disposes the certificate after each attempt.

For the mTLS lab, the probe must trust the lab server's CA, and the server must trust the CA that issued the client certificate.

Set the path through User Secrets:

```bash
dotnet user-secrets set "TlsProbe:ClientCertificatePath" \
  "$(pwd)/lab/certificates/generated/client.pfx" \
  --project src/CertHub.Api
```

The lab generator uses the same PFX password for server and client bundles. In the terminal that starts the API, after setting `CERTHUB_LAB_PFX_PASSWORD` as in the [lab setup guide](../../lab/README.md):

```bash
export TlsProbe__ClientCertificatePassword="${CERTHUB_LAB_PFX_PASSWORD:?Set the lab PFX password first}"
```

PowerShell:

```powershell
if ([string]::IsNullOrEmpty($env:CERTHUB_LAB_PFX_PASSWORD)) { throw 'Set the lab PFX password first' }
$env:TlsProbe__ClientCertificatePassword = $env:CERTHUB_LAB_PFX_PASSWORD
```

This keeps the password out of shell history. The variable must be set in the terminal that launches the API, not only in the Compose terminal.

Start the mTLS lab, then restart the API from the terminal with the password set:

```bash
docker compose -f lab/compose.yaml -f lab/compose.mtls.yaml up --build -d
dotnet run --project src/CertHub.Api/CertHub.Api.csproj --launch-profile https
```

Send the same request as before. The configured certificate is used for every allowed target; per-target credentials aren't supported.

To stop using a client certificate:

```bash
dotnet user-secrets remove "TlsProbe:ClientCertificatePath" --project src/CertHub.Api
unset TlsProbe__ClientCertificatePassword
```

In PowerShell, use `Remove-Item Env:TlsProbe__ClientCertificatePassword` in place of `unset`. Remove `TlsProbe:ClientCertificatePassword` from User Secrets as well if you set it there. Restart the API.

Stop the mTLS lab while its password is still set:

```bash
docker compose -f lab/compose.yaml -f lab/compose.mtls.yaml down
```

### Return to system trust

```bash
dotnet user-secrets remove "TlsProbe:TrustMode" --project src/CertHub.Api
dotnet user-secrets remove "TlsProbe:TrustConfigurationId" --project src/CertHub.Api
dotnet user-secrets remove "TlsProbe:RootCertificatePaths:0" --project src/CertHub.Api
```

Remove any extra root entries you added, then restart the API. The report should show mode `System` and configuration ID `system`. This changes only the probe's policy; the operating system trust store is untouched.

`TlsProbe` settings configure the API. Docker Compose reads the lab server's password from `CERTHUB_LAB_PFX_PASSWORD` separately.

## Deployment scope

The API is built for controlled local targets. It has no authentication or rate limiting, and the allowlist matches hostnames without restricting the IP addresses they resolve to. Hardening for public deployment is a planned milestone.

## Tests

```bash
dotnet test tests/CertHub.Domain.Tests/CertHub.Domain.Tests.csproj
dotnet test tests/CertHub.IntegrationTests/CertHub.IntegrationTests.csproj
```

The tests need neither Docker nor trust-store changes.

| Area | Coverage |
|---|---|
| Endpoint | Invalid input, denied targets and report serialization, using an in-process API with a stub probe |
| Probe | Real loopback TCP/TLS connections with temporary certificates: custom trust, validation failures, timeouts, cancellation and invalid configuration |
| Validity | Expired and not-yet-valid certificates with evidence kept; domain tests with fixed timestamps for the exact boundaries |
| Client certificates | Invalid configuration, missing private key and wrong password; mTLS with protected, empty-password and passwordless PFX files, confirmed by the fingerprint the test server observed; server rejection of missing and untrusted client certificates |
| SANs | Multiple DNS entries, IPv4 and IPv6 entries, empty arrays without a SAN extension, and DNS SANs kept after hostname mismatch |
| Chain | Leaf-to-root fingerprints on success, `NotTimeValid` after expired-leaf rejection, and empty arrays after DNS/TCP failure |
| ALPN | Configuration rules including the 255-character limit and case sensitivity; `h2` selection; TLS without ALPN; failed TLS when offers don't overlap |
| Error messages | Exact formatting for single and nested exceptions, the ten-exception cap, and the formatter's output in a real TLS failure |
