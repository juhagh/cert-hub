# CertHub

CertHub is a .NET 10 application for investigating TLS connectivity failures between services. It is motivated by operational troubleshooting challenges where certificate expiry, trust configuration and uncertainty about the certificate a service actually uses make failures difficult to diagnose.

The goal is to report what a connection attempt observed: which stages succeeded, where it failed, and what certificate and connection evidence remains available.

## Current Status

Active development. The server TLS probe is available through `POST /diagnostics/tls`, with request validation and an explicit hostname-and-port allowlist. This milestone is intended for controlled local targets.

Current capabilities include:

- DNS resolution and sequential TCP connection attempts across resolved addresses.
- Server TLS authentication with enforced certificate validation using system trust or configured custom root CAs.
- Optional operator-configured client PFX credentials for TLS client authentication, including passwordless PFX files.
- Configured client-certificate subject, issuer, validity dates, SHA-256 fingerprint and DNS/IP Subject Alternative Names (SANs), preserved in reports even when DNS, TCP or TLS fails.
- Reports distinguishing DNS, TCP, TLS authentication and certificate-validation outcomes.
- Server-certificate subject, issuer, validity dates, SHA-256 fingerprint and DNS/IP SAN capture, including when validation rejects the certificate.
- Hostname and certificate-chain validation findings with supporting platform error details.
- TLS authentication and connection failure messages containing exception types and inner-exception messages, limited to ten exceptions with an explicit truncation marker.
- Structured platform-built server chain evidence: certificate summaries in leaf-to-root order, per-certificate status codes and overall chain status codes, preserved when validation rejects the server.
- Dedicated `CERT_EXPIRED` and `CERT_NOT_YET_VALID` findings based on the server certificate dates and report evaluation time.
- Connected IP address, TCP-stage duration and negotiated TLS protocol and cipher suite when authentication succeeds.
- Optional operator-configured ALPN offers and the negotiated application protocol, such as `h2` or `http/1.1`, after successful TLS authentication. The default offer list is empty.
- A shared timeout across network diagnostic stages and propagation of caller cancellation. Client credential loading occurs before the timeout starts.
- HTTP request validation, target-policy enforcement and readable enum values in JSON responses.

The probe sends no HTTP request or other application data to the target. Revocation checking and automatic downloads of missing issuer certificates are disabled for this milestone.

`CertificateValidation` describes the server certificate. `TlsAuthentication: Passed` means the client-side authentication operation completed; it does not confirm that the server accepted a client certificate or granted application access. A configured client credential may not be selected or sent. `configuredClientCertificate` identifies the successfully loaded credential; it provides no evidence of selection, presentation or remote acceptance. It is null when no client credential is configured.

The server chain describes what the platform built under the configured trust policy; it can include locally available certificates and is not an exact record of certificates sent by the server. Empty chain or status arrays must be interpreted alongside the check outcomes.

A diagnostic response can return HTTP `200` while reporting a failed target connection. The status indicates that a report was returned; the report's outcomes describe the target.

## Build and Test

Prerequisite: the .NET 10 SDK.

Run from the repository root:

```bash
dotnet restore CertHub.slnx
dotnet build CertHub.slnx --no-restore
dotnet test tests/CertHub.Domain.Tests/CertHub.Domain.Tests.csproj
dotnet test tests/CertHub.IntegrationTests/CertHub.IntegrationTests.csproj
```

The Domain and integration suites cover:

- DNS resolution failure, empty address results, timeout reporting and caller cancellation during resolution.
- TCP connection refusal and fallback to a second address while preserving the first connection failure finding.
- Probe configuration, certificate validation and evidence preservation, custom-root trust, TLS timeouts and caller cancellation.
- Certificate-validity rules before, within and at both boundaries of the validity window.
- Rejection of expired and not-yet-valid server certificates issued by a trusted test CA, with certificate evidence and dedicated validity findings preserved.
- Request validation, target policy and HTTP endpoint behaviour.
- Client credential configuration, rejection of PFX files without a private key and incorrect PFX passwords.
- Configured client metadata on successful authentication and DNS/TCP failures, preservation on server-certificate and remote client rejection, null evidence without a configured credential, and API serialization independently of the server certificate.
- Built-chain certificate order and fingerprints on successful authentication, retained chain evidence and `NotTimeValid` statuses after expired-certificate rejection, empty chain evidence on DNS/TCP failure, and nested chain JSON serialization.
- Multiple DNS, IPv4 and IPv6 SAN entries, empty arrays for absent entry types, preservation of DNS SAN evidence on hostname mismatch, and JSON serialization of DNS/IP arrays.
- Exact exception formatting for single and nested failures, the ten-exception boundary and truncation, plus formatter wiring in a real TLS failure report.
- ALPN configuration validation, successful `h2` negotiation, successful TLS without ALPN on either peer, TLS failure when offers do not overlap, and API serialization of the selected protocol.
- Successful client authentication using protected and passwordless PFX files, confirmed by the server-observed client certificate fingerprint.
- Server-side rejection of missing client credentials and of a presented client certificate issued by an untrusted CA.

The mTLS tests use server-side observations to distinguish certificate presentation from successful authentication. These observations belong to the test harness; the production probe cannot infer remote acceptance from client-side completion alone.

Tests use in-process API hosting, loopback servers, dynamically assigned ports and temporary certificates. Endpoint tests use a stub probe; connection tests exercise real TCP/TLS behaviour. Tests do not require Docker, externally hosted target services or changes to the machine's trust store.

Domain tests use fixed timestamps to verify certificate-validity rules, including acceptance at the exact `NotBefore` and `NotAfter` boundaries. Integration tests generate expired and not-yet-valid server certificates under a currently valid, trusted test CA. They verify `CERT_EXPIRED` or `CERT_NOT_YET_VALID` alongside the existing `CERT_CHAIN_INVALID` finding and its `NotTimeValid` platform detail. The domain evaluator uses the report's evaluation time and adds explanatory findings without changing TLS acceptance.

DNS failure, empty-result, timeout and cancellation tests use controlled implementations of `IHostResolver`, making those scenarios independent of local hosts entries, DNS caches and configured DNS servers. Production resolution uses `SystemHostResolver`, which delegates to the operating system. Other loopback connection tests continue to exercise system resolution for local addresses.

The address fallback test supplies IPv6 loopback (`::1`) before IPv4 loopback (`127.0.0.1`) and connects to an IPv4-only test server. It verifies that the first connection failure remains in the report after successful TCP and TLS authentication through the second address. This test requires IPv6 support.

GitHub Actions restores, builds and runs both the Domain and integration suites in Release configuration on Ubuntu for pull requests targeting `main` and pushes to `main`.

## Run the API

```bash
dotnet run --project src/CertHub.Api/CertHub.Api.csproj --launch-profile https
```

The current HTTPS launch profile uses `https://localhost:7297`. Trust the ASP.NET Core development certificate if needed with `dotnet dev-certs https --trust`.

Development configuration permits the target `localhost:8443`; the base configuration denies all targets. With the lab running:

```bash
curl --silent --show-error --include \
  https://localhost:7297/diagnostics/tls \
  -H 'Content-Type: application/json' \
  -d '{"hostname":"localhost","port":8443}'
```

The default probe uses system trust, so rejection of the locally issued lab certificate is expected unless its CA is trusted under the configured policy. Allowing a target and trusting its certificate are separate settings.

See the [TLS diagnostics API guide](docs/api/tls-diagnostics.md) for request rules, response examples, allowlist configuration, custom-root trust, client PFX configuration, ALPN offers and timeout behaviour.

The API currently has no authentication or rate limiting. Its hostname-and-port allowlist does not restrict resolved IP addresses. Public deployment requires further access controls and network-target policy.

## TLS Lab

Start with the [TLS lab setup guide](lab/README.md) for a fresh-clone walkthrough covering prerequisites, certificate generation, password prompts, Docker startup, API trust settings and cleanup. The .NET 10 file-based generator creates valid and expired server certificate bundles and client credentials with dates relative to generation time and refuses to overwrite existing output. It requires no OpenSSL or Bash for generation; macOS execution is verified, while Windows and Linux validation remain pending.

A separate Docker-based lab provides controlled scenarios for learning and investigating TLS behaviour:

- [Valid server TLS](lab/scenarios/01-valid-server-tls.md)
- [Untrusted certificate authority](lab/scenarios/02-untrusted-ca.md)
- [Hostname mismatch](lab/scenarios/03-hostname-mismatch.md)
- [Expired server certificate and recovery](lab/scenarios/04-expired-server-certificate.md)
- [Mutual TLS: missing, trusted and untrusted client certificates](lab/scenarios/05-mutual-tls.md)
- [ALPN negotiation: selection, no offer and no shared protocol](lab/scenarios/06-alpn-negotiation.md)

The lab uses a locally generated root CA and server certificate. Generated certificates, private keys and PFX files are excluded from Git and the Docker build context. The server certificate is mounted read-only at runtime, and its password is supplied through the `CERTHUB_LAB_PFX_PASSWORD` environment variable.

After following the setup guide to generate certificates and set `CERTHUB_LAB_PFX_PASSWORD`, start the valid server from the repository root:

```bash
docker compose -f lab/compose.yaml up --build -d
```

The expired-certificate scenario uses `lab/compose.expired.yaml` alongside the base configuration to select a separate expired PFX without replacing the valid certificate. It records OpenSSL verification, curl rejection, the CertHub API's `CERT_EXPIRED` report and successful recovery after restoring the valid PFX under the same custom-root trust configuration. See the scenario guide for certificate generation, configuration, execution and cleanup commands.

The lab is separate from the integration-test servers. Both expired and not-yet-valid certificates are covered by integration tests. The optional mTLS lab requires a client certificate validated against an explicitly configured lab CA. Manual checks on macOS demonstrated rejection without a client certificate, acceptance with a trusted client certificate and rejection with a certificate issued by a different CA. See the mTLS scenario for commands and observed results.

The CertHub probe can now load an optional client PFX and make it available during TLS authentication. It continues to validate the server certificate independently. Remote client-certificate acceptance is not established by the current report; see the API guide for configuration and reporting limits. A Docker lab scenario for not-yet-valid certificates remains planned.

## Architecture

The solution separates diagnostic contracts, use-case orchestration and networking implementation:

| Project | Responsibility |
|---|---|
| `CertHub.Domain` | Diagnostic report types, outcomes, findings and certificate-validity evaluation |
| `CertHub.Application` | Diagnostic request, use case and TLS probe interface |
| `CertHub.Infrastructure` | DNS, TCP, TLS probing and certificate evidence extraction |
| `CertHub.Api` | HTTP endpoint, request validation, target policy and dependency composition |

The product projects do not reference the lab server. Within Infrastructure, `TlsProbe` depends on `IHostResolver`; `SystemHostResolver` supplies real address resolution, while tests can substitute controlled results or failures.

Design documentation:

- [Architecture overview](docs/architecture/overview.md)
- [Application structure decision](docs/decisions/0001-application-structure.md)
- [Diagnostic report design](docs/architecture/diagnostic-report.md)
- [TLS diagnostics API](docs/api/tls-diagnostics.md)

## Next Steps

- Improve diagnostic evidence and report presentation as further scenarios are added.
- Define access controls and resolved-address restrictions before broader deployment.

Later milestones include richer client-authentication evidence, persistent history, scheduled monitoring, expiry alerts and Azure deployment.

## Repository Structure

- `src/` — domain, application, infrastructure and API projects.
- `tests/` — test projects and self-contained TLS test servers.
- `lab/` — Docker lab server, certificate configuration and diagnostic scenarios.
- `docs/` — API guides, architecture documentation and decision records.
