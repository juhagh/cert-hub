# CertHub architecture overview

## Problem

TLS failures between services are hard to diagnose when the certificate configuration, trust relationships and runtime behaviour aren't visible. Typical questions during an incident are:

- Which certificate and trust store is this service actually using?
- What does the chain look like, and what does each side need to trust?
- Is this a certificate failure or something else, when the logs give one line?
- Has the renewed certificate actually been loaded by the service?

CertHub answers these by reporting the outcome of each connection stage together with the evidence collected from the attempt.

## How a diagnostic works

The caller supplies a hostname and port. CertHub resolves the name, connects over TCP, and performs a TLS handshake using the hostname for server identity validation.

- Certificate details, validation findings and connection errors are reported stage by stage.
- No HTTP request or other application data is sent to the target.
- A failed handshake is a normal diagnostic result, and evidence collected before the failure is kept.
- A single timeout bounds the attempt, and caller cancellation is supported.
- Only targets on an explicit allowlist can be probed.

Certificate validation is always enforced. Findings report what was observed, kept separate from possible causes.

## Current scope

- On-demand server TLS diagnostics against allowed targets
- System or custom-root trust
- An optional operator-configured client certificate for mTLS targets
- Optional ALPN offers

## Roadmap

- Richer client-certificate evidence for mTLS
- Persistent diagnostic history
- Scheduled monitoring and certificate expiry alerts
- Authentication, rate limiting and resolved-address restrictions
- Azure deployment with operational logging and automated delivery

## Application structure

The solution uses a layered structure with dependencies pointing towards the domain and application layers. See [ADR 0001](../decisions/0001-application-structure.md).

- **Domain:** diagnostic concepts and rules, with no dependency on networking, storage or ASP.NET.
- **Application:** use cases, and interfaces for external capabilities.
- **Infrastructure:** DNS, TCP and TLS probing, and later persistence and notifications.
- **Api:** HTTP contracts, request validation, response mapping and dependency composition.

The TLS lab server is part of the solution but has no project references to or from the product projects. They interact only over the network.

## TLS lab

The lab provides controlled, reproducible scenarios: a valid server first, then one failure at a time, such as an untrusted CA, a hostname mismatch or an expired certificate, plus mTLS and ALPN.

Each scenario documents its configuration, expected result, recorded evidence and resolution, so CertHub's behaviour can be checked against a known cause. See the [lab setup guide](../../lab/README.md).
