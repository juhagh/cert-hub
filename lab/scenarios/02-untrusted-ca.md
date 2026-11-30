# 02 Untrusted CA

## Purpose

Show certificate validation failing when the client doesn't trust the CA that issued the server certificate.

## Setup

- **Server:** `CertHub.Lab.Server` in Docker, at `https://localhost:8443`.
- **Client:** curl on the host.
- **Server certificate:** issued by the lab root CA, with `DNS:localhost` in its SAN.
- **Client trust:** no `--cacert`. curl uses its default trust store, which doesn't contain the lab CA.
- **Authentication:** server only; no client certificate is requested.

## Expected result

TCP connects, certificate validation fails during the handshake, no HTTP request is sent, and curl exits with code `60`.

## Run

Follow the [lab setup guide](../README.md) to generate certificates and set `CERTHUB_LAB_PFX_PASSWORD`. Run from the repository root with the base Compose file; if another override is running, stop it first using the same files it was started with.

```bash
docker compose -f lab/compose.yaml config --quiet
docker compose -f lab/compose.yaml up --build -d
docker compose -f lab/compose.yaml logs tls-server
```

Call the server without `--cacert`:

```bash
curl \
  --verbose \
  https://localhost:8443/

echo $?
```

## Evidence

Recorded on 7 October 2026:

```text
* Host localhost:8443 was resolved.
* IPv6: ::1
* IPv4: 127.0.0.1
*   Trying [::1]:8443...
* connect to ::1 port 8443 from ::1 port 51832 failed: Connection refused
*   Trying 127.0.0.1:8443...
* Connected to localhost (127.0.0.1) port 8443
* (304) (OUT), TLS handshake, Client hello (1):
*  CAfile: /etc/ssl/cert.pem
...
* SSL certificate problem: unable to get local issuer certificate
* Closing connection
curl: (60) SSL certificate problem: unable to get local issuer certificate
More details here: https://curl.se/docs/sslcerts.html

curl failed to verify the legitimacy of the server and therefore could not
establish a secure connection to it. To learn more about this situation and
how to fix it, please visit the web page mentioned above.
```

```text
60
```

`unable to get local issuer certificate` means curl couldn't build a chain to any CA in its default store (`/etc/ssl/cert.pem`). The refused IPv6 connection is the usual IPv4-only fallback and unrelated to the certificate.

## Resolution

Give the client the lab CA, as in [scenario 01](01-valid-server-tls.md). In CertHub, the equivalent is custom-root trust; under system trust the probe reports `CERT_CHAIN_INVALID` with `PartialChain`, as shown in the [API guide](../../docs/api/tls-diagnostics.md).

## Cleanup

```bash
docker compose -f lab/compose.yaml down
```
