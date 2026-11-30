# CertHub

[![CI](https://github.com/juhagh/cert-hub/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/juhagh/cert-hub/actions/workflows/ci.yml)
[![.NET](https://img.shields.io/badge/.NET-10-512BD4?logo=dotnet)](https://dotnet.microsoft.com)
[![TLS](https://img.shields.io/badge/TLS-mTLS%20%C2%B7%20ALPN-0A7E8C)](docs/api/tls-diagnostics.md)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](https://www.docker.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A .NET 10 API for diagnosing TLS connection failures between services. Give it a hostname and port, and it reports exactly where the connection broke (DNS, TCP, TLS handshake or certificate validation) along with the certificate and chain evidence it collected on the way, even when the connection fails.

## Why I built it

In 20 years of telecom integration and production support, a frequent occurrence of incidents I worked on was issues with certificates: an expired leaf, a missing intermediate, the wrong CA in a trust store, or a service presenting a different certificate than everyone assumed. The usual tools either fail with a one-line error or need a lot of manual `openssl` work to interpret. CertHub turns that investigation into a single structured report.

## Key engineering decisions

- **Evidence survives failure.** The certificate, SANs and built chain are captured even when validation rejects the server, because the rejected certificate is usually the thing you need to see.
- **Stage-by-stage outcomes.** DNS, TCP, TLS authentication and certificate validation each report `Passed`, `Failed` or `NotEvaluated`, with stable finding codes such as `CERT_EXPIRED`, `CERT_HOSTNAME_MISMATCH` and `CERT_CHAIN_INVALID`.
- **Safe by default.** The API only probes targets on an explicit hostname-and-port allowlist (the base configuration allows none), never sends application data to the target, and always enforces certificate validation.
- **Testable networking.** DNS resolution sits behind `IHostResolver`, so timeouts, empty results and failures are tested deterministically. TLS behaviour is tested against real loopback servers with temporary certificates.
- **A reproducible lab.** A Docker lab with a generated CA recreates common failure scenarios (untrusted CA, hostname mismatch, expired certificate, mTLS, ALPN) so each finding can be demonstrated end to end.

## Quick start

Requires the .NET 10 SDK. The test suite runs real TCP/TLS connections against loopback servers and needs no Docker or trust-store changes:

```bash
dotnet restore CertHub.slnx
dotnet build CertHub.slnx --no-restore
dotnet test tests/CertHub.IntegrationTests/CertHub.IntegrationTests.csproj
```

To run the API against a live target, follow the [TLS lab setup guide](lab/README.md), which generates the lab certificates, starts the Docker server and configures trust.

## Example report

`POST /diagnostics/tls` with `{"hostname":"localhost","port":8443}`, against the lab server with system trust (the lab CA isn't trusted), trimmed:

```json
{
  "hostname": "localhost",
  "port": 8443,
  "dnsResolution": "Passed",
  "tcpConnection": "Passed",
  "tlsAuthentication": "Failed",
  "certificateValidation": "Failed",
  "certificate": {
    "subject": "CN=localhost",
    "issuer": "CN=CertHub Lab Root CA",
    "notAfter": "2027-01-05T04:38:12+00:00",
    "sha256Fingerprint": "80E68459EEE4DC63E177B92F7F45FFA518B3FC9A6F99493FE3EACC29AA65C421",
    "dnsNames": ["localhost"]
  },
  "serverChainStatusCodes": ["PartialChain"],
  "trustContext": { "mode": "System" },
  "findings": [
    { "code": "TCP_CONNECTION_FAILED", "message": "::1 - ConnectionRefused: Connection refused" },
    { "code": "CERT_CHAIN_INVALID", "message": "Chain validation failed under the configured policy. [PartialChain: ...]" },
    { "code": "TLS_AUTHENTICATION_FAILED", "message": "The remote certificate was rejected by ..." }
  ]
}
```

The report shows that DNS and TCP were fine (IPv6 was refused, then IPv4 connected), and that the failure is a trust problem: the issuing CA isn't in the trust store. The API returns `200` whenever it produces a report; the outcomes describe the target. The full response format is in the [TLS diagnostics API guide](docs/api/tls-diagnostics.md).

## What it reports

- **DNS:** resolved addresses, with failures, empty results and timeouts reported separately
- **TCP:** sequential attempts across resolved addresses, the connected IP and connect duration, plus findings for addresses that failed first
- **TLS:** negotiated protocol and cipher suite, and the ALPN result (`h2`, `http/1.1`) when the operator configures ALPN offers
- **Server certificate:** subject, issuer, validity dates, SHA-256 fingerprint and DNS/IP SANs
- **Chain:** the platform-built chain from leaf to root, with per-certificate and overall status codes
- **Validity:** dedicated `CERT_EXPIRED` and `CERT_NOT_YET_VALID` findings based on the evaluation time
- **Client certificate (mTLS):** an optional operator-configured client PFX, with its details recorded in the report
- **Errors:** TLS exception chains, capped at ten nested exceptions

A single timeout covers all network stages, and caller cancellation is honoured throughout.

Two notes on interpreting reports. The chain is the one the platform built under the configured trust policy, so it can include locally available certificates rather than only what the server sent. With mTLS, `TlsAuthentication: Passed` means the handshake completed on the client side; the server's acceptance of the client certificate is shown by the target's response, not by the probe.

## Architecture

| Project | Responsibility |
| --- | --- |
| `CertHub.Domain` | Report types, outcomes, findings and certificate-validity rules |
| `CertHub.Application` | Diagnostic request, use case and `ITlsProbe` interface |
| `CertHub.Infrastructure` | DNS, TCP and TLS probing, certificate and chain evidence extraction |
| `CertHub.Api` | HTTP endpoint, request validation, target allowlist and composition |

More detail:

- [Architecture overview](docs/architecture/overview.md)
- [Diagnostic report design](docs/architecture/diagnostic-report.md)
- [ADR 0001: application structure](docs/decisions/0001-application-structure.md)
- [TLS diagnostics API guide](docs/api/tls-diagnostics.md): request rules, allowlist, custom-root trust, client PFX, ALPN and timeouts

## Running the API

```bash
dotnet dev-certs https --trust
dotnet run --project src/CertHub.Api/CertHub.Api.csproj --launch-profile https
```

The API listens on `https://localhost:7297`. In Development, the allowlist permits `localhost:8443`, the lab server:

```bash
curl --silent --show-error \
  -X POST https://localhost:7297/diagnostics/tls \
  -H 'Content-Type: application/json' \
  -d '{"hostname":"localhost","port":8443}'
```

By default the probe uses system trust, so the lab certificate is rejected until you configure the lab CA as a custom root. The [lab guide](lab/README.md) shows how. The allowlist and trust settings are configured separately.

## TLS lab

The Docker lab runs a TLS server with certificates from a locally generated root CA. Certificates are generated by a .NET file-based tool (`lab/tools/GenerateCertificates.cs`) with no OpenSSL dependency, and private keys stay out of Git and the Docker build context.

| Scenario | What it demonstrates |
| --- | --- |
| [Valid server TLS](lab/scenarios/01-valid-server-tls.md) | A successful handshake against the lab CA |
| [Untrusted CA](lab/scenarios/02-untrusted-ca.md) | Validation failure when the client doesn't trust the issuing CA |
| [Hostname mismatch](lab/scenarios/03-hostname-mismatch.md) | A trusted certificate presented for the wrong hostname |
| [Expired certificate and recovery](lab/scenarios/04-expired-server-certificate.md) | OpenSSL, curl and CertHub's `CERT_EXPIRED` report, then recovery after restoring the valid certificate |
| [Mutual TLS](lab/scenarios/05-mutual-tls.md) | Missing, trusted and untrusted client certificates |
| [ALPN negotiation](lab/scenarios/06-alpn-negotiation.md) | Protocol selection, no offer, and no shared protocol |

Start with the [lab setup guide](lab/README.md).

## Testing

The test suites cover:

- DNS failure, empty results, timeouts and cancellation, using a controlled `IHostResolver`
- TCP refusal and fallback from IPv6 to IPv4, with the first failure kept in the report
- Certificate validity at and around the `NotBefore` and `NotAfter` boundaries
- Expired, not-yet-valid, untrusted and hostname-mismatched server certificates, issued by a test CA
- Chain order, fingerprints and status codes, including after rejection
- mTLS with protected and passwordless PFX files, verified by the server-observed client fingerprint, plus server rejection of missing and untrusted client certificates
- ALPN negotiation, non-overlapping offers and TLS without ALPN
- Request validation, the target allowlist and JSON serialization of the full report

Integration tests host the API in process and use loopback servers on dynamic ports with temporary certificates. The IPv6 fallback test needs IPv6 support on the machine.

```bash
dotnet test tests/CertHub.Domain.Tests/CertHub.Domain.Tests.csproj
dotnet test tests/CertHub.IntegrationTests/CertHub.IntegrationTests.csproj
```

GitHub Actions builds the solution and the certificate generator, then runs both suites in Release on every push and pull request to `main`.

## Roadmap

- Authentication, rate limiting and restrictions on resolved IP addresses, before any public deployment
- A Docker lab scenario for not-yet-valid certificates (already covered by integration tests)
- Richer client-certificate evidence for mTLS
- Probe history, scheduled monitoring and expiry alerts
- Azure deployment

Revocation checking and automatic download of missing issuer certificates are currently turned off.

## Repository structure

```text
src/      Domain, Application, Infrastructure and API projects
tests/    Domain and integration tests, with self-contained TLS test servers
lab/      Docker lab server, certificate generator and scenario guides
docs/     API guide, architecture notes and decision records
```

## License

[MIT](LICENSE) — Copyright © 2026 Juha Anttila.
