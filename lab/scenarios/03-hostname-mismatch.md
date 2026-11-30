# 03 Hostname mismatch

## Purpose

Show certificate validation failing when a trusted certificate is presented for the wrong hostname.

## Setup

- **Server:** `CertHub.Lab.Server` in Docker, on port `8443`.
- **Client:** curl on the host, using `--resolve` to reach the server as `wrong-host.example`.
- **Server certificate:** issued by the lab root CA, with only `DNS:localhost` in its SAN.
- **Client trust:** the lab CA is passed to curl with `--cacert`.
- **Authentication:** server only; no client certificate is requested.

## Expected result

TCP connects and the chain is trusted, but hostname validation rejects the certificate. curl sends no HTTP request and exits with code `60`.

## Run

Follow the [lab setup guide](../README.md) to generate certificates and set `CERTHUB_LAB_PFX_PASSWORD`. Run from the repository root with the base Compose file; if another override is running, stop it first using the same files it was started with.

```bash
docker compose -f lab/compose.yaml config --quiet
docker compose -f lab/compose.yaml up --build -d
docker compose -f lab/compose.yaml logs tls-server
```

```bash
curl \
  --verbose \
  --noproxy "*" \
  --cacert lab/certificates/generated/certhub-lab-root-ca.cert.pem \
  --resolve wrong-host.example:8443:127.0.0.1 \
  https://wrong-host.example:8443/

echo $?
```

## Evidence

Recorded on 7 October 2026. With this curl backend, the TLS 1.3 handshake completes before curl checks the hostname and rejects the connection:

```text
* Added wrong-host.example:8443:127.0.0.1 to DNS cache
* Hostname wrong-host.example was found in DNS cache
*   Trying 127.0.0.1:8443...
* Connected to wrong-host.example (127.0.0.1) port 8443
...
* (304) (IN), TLS handshake, Finished (20):
* (304) (OUT), TLS handshake, Finished (20):
* SSL connection using TLSv1.3 / AEAD-AES256-GCM-SHA384 / [blank] / UNDEF
...
*  subjectAltName does not match host name wrong-host.example
* SSL: no alternative certificate subject name matches target host name 'wrong-host.example'
* Closing connection
curl: (60) SSL: no alternative certificate subject name matches target host name 'wrong-host.example'
More details here: https://curl.se/docs/sslcerts.html

curl failed to verify the legitimacy of the server and therefore could not
establish a secure connection to it. To learn more about this situation and
how to fix it, please visit the web page mentioned above.
60
```

CertHub's integration tests cover the same condition: the probe reports `CERT_HOSTNAME_MISMATCH`, and the report's `dnsNames` shows which names the certificate actually covers.

## Resolution

Connect using a name the certificate covers, `https://localhost:8443/`, with the lab CA supplied. In production, the fix is either correcting the client's target name or reissuing the certificate with the missing SAN.

## Cleanup

```bash
docker compose -f lab/compose.yaml down
```
