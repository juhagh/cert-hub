# 0001 Use a layered application structure

## Status
Accepted

## Context
CertHub must perform real TLS handshakes and certificate inspections, but the diagnostic logic should stay testable without reproducing every possible network failure. The tool will later add storage, monitoring and external integrations, and these must not couple the core diagnostic rules to specific technologies. Separating TLS concepts, use-case orchestration and infrastructure details lets networking, persistence or hosting change without changing the core diagnostic logic.

## Decision
The application is structured into four layers, with dependencies pointing inward:

- **Domain:** a class library with the TLS diagnostic concepts, rules and evaluation logic. It depends on no other layer and has no knowledge of networking, storage or ASP.NET.
- **Application:** defines the use cases and the probing interfaces needed to run TLS diagnostics. It orchestrates domain logic but doesn't implement technical details.
- **Infrastructure:** implements the Application interfaces, starting with TLS probing. Persistence and notifications will be added here in later milestones.
- **Api:** the entry point and composition root, wiring the Application and Infrastructure layers together.

The lab server is a standalone TLS playground for simulating handshake scenarios, certificate problems and failure modes. It is part of the solution but has no project references to or from the other projects.

## Consequences
- **Testability:** Domain and Application tests run without network connections or infrastructure, so they're fast and deterministic.
- **Separation of concerns:** TLS implementation details, storage and monitoring stay outside the core diagnostic logic.
- **Extensibility:** new infrastructure can be added behind Application interfaces with limited changes to core logic, though new capabilities may still need contract and use-case changes.
- **Integration tests still needed:** real handshakes, certificate chains and TLS edge cases have to be verified against live connections.
- **More structure:** several projects is more structure than a small application strictly needs. The trade-off is clarity as the tool grows.
- **Interfaces where they earn their place:** interfaces are introduced at external boundaries for separation and testing, not for every class.
