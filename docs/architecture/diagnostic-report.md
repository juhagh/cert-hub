# Diagnostic report design

## Purpose

A CertHub report records what happened during one TLS connection attempt and the evidence that explains it. A failed connection is a normal result, not an error: the report shows which stage failed and keeps everything collected before the failure. Findings describe what was observed, separately from what might have caused it.

## Scope

The probe takes a DNS hostname and port, such as `localhost:8443`, and sends no HTTP request or other application data. IP-address targets aren't supported.

Server trust and an optional client PFX are configured by the operator, independently of each other. API callers never supply certificate paths or passwords.

## Target

The report records the requested hostname and port, the IP address actually connected to, and the UTC time of the attempt. The requested hostname is used for server identity validation.

## Check outcomes

Each check reports one of three outcomes:

- **Passed:** the check completed successfully.
- **Failed:** the check ran and detected a failure.
- **NotEvaluated:** the check wasn't reached.

| Check | Passed | Failed | NotEvaluated |
|---|---|---|---|
| DNS resolution | At least one address resolved | Resolution failed | Not attempted |
| TCP connection | A connection was established | All connection attempts failed | No connection attempted |
| TLS authentication | The client-side handshake completed under the configured policy | The handshake failed, including certificate rejection | No TCP connection |
| Certificate validation | The server certificate was accepted under the configured policy | Validation found one or more errors | Validation wasn't reached |

Certificate validation runs inside TLS authentication, so a rejected server certificate fails both checks. A failed check never removes evidence that was already collected.

## Evidence

| Section | Contents |
|---|---|
| Connection | Connected IP, TCP-stage duration (including earlier failed address attempts), and TLS version, cipher suite and application protocol after a successful handshake |
| Server certificate | Subject, issuer, validity dates, SHA-256 fingerprint, DNS SANs and IP SANs |
| Configured client certificate | The same fields for the loaded client PFX, or null when none is configured |
| Certificate chain | The platform-built server chain, leaf first, with status codes per certificate and for the chain overall |
| Findings | A stable code and a readable message with supporting details |
| Trust context | Trust mode, configuration ID, custom-root fingerprints and evaluation time |

Evidence that wasn't collected is null or empty. Missing evidence is never a sign that a check passed.

### Subject Alternative Names

`CertificateSummary.DnsNames` and `CertificateSummary.IpAddresses` hold the DNS and IP entries from the SAN extension, for both the server and client certificate summaries.

Each collection is empty when that entry type is absent. DNS entries are kept as the platform parses them, without lowercasing, deduplication or matching. IP entries use `IPAddress.ToString()`. Order is preserved within each type. Other SAN types such as URI or email aren't represented, and the subject CN is never used to fill in DNS entries.

Extracting SANs doesn't affect acceptance; platform validation decides hostname matching. DNS SANs are still reported when hostname validation rejects the certificate, which makes mismatches easy to see.

### Server certificate chain

`TlsDiagnosticReport.ServerCertificateChain` is an immutable list of `CertificateChainElement` values, leaf first. Each element holds a `CertificateSummary` and its `StatusCodes`. An incomplete chain stops before the root.

`TlsDiagnosticReport.ServerChainStatusCodes` holds the overall chain status. Status values are `X509ChainStatusFlags` names, and the descriptive text goes in the `CERT_CHAIN_INVALID` finding. Status sets can differ between platforms.

The probe copies certificate summaries and statuses during the validation callback, before the platform disposes the chain. The domain report holds no live certificate or chain objects. Capturing evidence never changes the validation result.

The chain is the one the platform built under the configured trust policy, so it can include locally available certificates or configured custom roots, not only what the server sent. Automatic issuer downloads are disabled.

Chain evidence is kept after the certificate is rejected. For an expired leaf under a valid root, `NotTimeValid` appears on the leaf and in the overall status, and the root's status list is empty.

Both collections are empty when no chain was captured, such as after a DNS or TCP failure. Chain status doesn't cover hostname matching, so an empty status list has to be read alongside the check outcomes.

### Client certificate

`ConfiguredClientCertificate` holds the metadata of the client PFX after it loads and passes the private-key check. It's null when no client certificate is configured. A PFX that can't be loaded, or has no private key, throws a configuration exception instead of producing a report.

The summary is captured before networking, so it appears in every report, including DNS, TCP and TLS failures. It excludes file paths, passwords and key material. Its validity dates are metadata only; the probe doesn't validate the client certificate.

`TlsAuthentication: Passed` means the handshake completed on the client side. It isn't confirmation of mutual authentication: depending on the protocol and server, a rejected client certificate may only become visible on the first application request, and the probe stops after the handshake. `CertificateValidation` always refers to the server certificate.

The integration tests verify presentation, acceptance and rejection of client certificates by observing the test server directly.

### Application protocol negotiation

`TlsProbeOptions.ApplicationProtocols` is an ordered list of ALPN identifiers, empty by default. The entries are passed to `SslClientAuthenticationOptions.ApplicationProtocols` in configured order.

Identifiers must be non-empty printable ASCII of at most 255 characters, with no duplicates under case-sensitive comparison. Values aren't trimmed or normalized. This is CertHub's own rule; ALPN itself allows arbitrary bytes.

After a successful handshake, the probe copies `SslStream.NegotiatedApplicationProtocol` into `ConnectionSummary.ApplicationProtocol`. The field is null when no protocol was negotiated or the handshake failed. TLS can succeed without ALPN, so there's no separate ALPN outcome.

The server selects the protocol from the offers. Because CertHub sends no application data, a selected protocol doesn't confirm HTTP behaviour or application access.

## Validation policy

Certificate validation is always enforced. The probe captures certificate details and validation errors, then rejects certificates that fail the policy. It never accepts an invalid certificate just to finish the handshake.

The platform checks:

- server identity against the requested hostname
- chain trust
- validity periods
- suitability for TLS server authentication

CertHub turns those results into findings. Revocation checking and automatic issuer downloads are disabled; the report doesn't yet have fields recording this policy.

## Trust context

There are two trust modes:

- **System:** the operating system's trust anchors.
- **CustomRoots:** explicitly configured root certificates.

Each report records the mode and a configuration ID, such as `system` or `certhub-lab`, plus the fingerprints of any custom roots. System trust varies between machines, so the same ID doesn't guarantee the same trust store. Trust is configured by the operator; API callers can't upload CA certificates.

## Findings

A report can contain several findings, for example an expired certificate that also fails hostname validation.

| Stage | Codes |
|---|---|
| DNS | `DNS_RESOLUTION_FAILED`, `DNS_TIMEOUT` |
| TCP | `TCP_CONNECTION_FAILED`, `TCP_TIMEOUT` |
| TLS | `TLS_AUTHENTICATION_FAILED`, `TLS_CONNECTION_FAILED`, `TLS_TIMEOUT` |
| Certificate | `CERT_NOT_PRESENTED`, `CERT_HOSTNAME_MISMATCH`, `CERT_CHAIN_INVALID`, `CERT_EXPIRED`, `CERT_NOT_YET_VALID` |

Incomplete chains and invalid key usage appear as platform details under `CERT_CHAIN_INVALID` rather than as their own codes. Unexpected implementation errors propagate as exceptions.

A timeout doesn't prove the server is down, so the finding reports the timeout and the stage, not a cause.

### TLS failure messages

`TlsExceptionFormatter` in Infrastructure builds the messages for both `TLS_AUTHENTICATION_FAILED` (`AuthenticationException`) and `TLS_CONNECTION_FAILED` (`IOException`). It walks the `InnerException` chain from outermost to innermost and joins `TypeName: Message` entries with ` --> `.

The chain is capped at ten entries. If more remain, `[Further inner exceptions omitted]` is appended. Individual messages aren't truncated, and `AggregateException` branches aren't expanded.

Stack traces aren't included, and message text is kept as is. Platform wording and exception types aren't portable, so CertHub doesn't classify causes by matching text. Findings hold strings only, never platform exception objects.

Caller cancellation still takes precedence in both handlers. Formatter tests cover exact output and both sides of the ten-entry cap, and the ALPN no-overlap integration test checks that the formatted type prefix reaches the report.

## Timeout and cancellation

One timeout covers all network stages and starts after the client PFX is loaded. PFX loading itself isn't cancellable by the timeout.

When the timeout expires, the report names the stage and keeps the evidence collected so far. Caller cancellation propagates to the caller instead of being reported as a target timeout.

## Example outcomes

| Scenario | DNS | TCP | TLS authentication | Certificate validation |
|---|---|---|---|---|
| Valid server certificate | Passed | Passed | Passed | Passed |
| Untrusted certificate chain | Passed | Passed | Failed | Failed |
| Hostname mismatch | Passed | Passed | Failed | Failed |
| Expired certificate | Passed | Passed | Failed | Failed |
| TLS failure before validation (e.g. no shared ALPN protocol) | Passed | Passed | Failed | NotEvaluated |
| TCP connection refused | Passed | Failed | NotEvaluated | NotEvaluated |
| DNS resolution failure | Failed | NotEvaluated | NotEvaluated | NotEvaluated |

Certificate details remain available when validation fails. Negotiated connection details are recorded only after a successful handshake.

## Types

In `CertHub.Domain/Diagnostics/`:

- `CheckOutcome`: `Passed`, `Failed` or `NotEvaluated`
- `DiagnosticFinding`: a finding code and message
- `CertificateSummary`: certificate metadata with immutable DNS and IP SAN collections, used for both server and client certificates
- `CertificateChainElement`: one chain element's summary and status codes
- `TlsDiagnosticReport`: target, outcomes, certificate summaries, chain evidence, connection details, findings and trust context
- `ConnectionSummary`: connected IP, TCP duration and negotiated TLS details
- `TrustContext` and `TrustMode`: the trust configuration used for the attempt
