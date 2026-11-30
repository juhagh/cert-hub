# 01 Valid server TLS

## Purpose

Establish a successful, validated TLS connection to the lab server as the baseline for the failure scenarios.

## Setup

- **Server:** `CertHub.Lab.Server` in Docker, at `https://localhost:8443`.
- **Client:** curl on the host.
- **Server certificate:** issued by the lab root CA, with `DNS:localhost` in its SAN.
- **Client trust:** the lab CA is passed to curl with `--cacert`. The machine's trust store is unchanged.
- **Authentication:** server only; no client certificate is requested.

## Expected result

curl trusts the chain, the hostname matches, and the HTTPS request succeeds.

## Run

Follow the [lab setup guide](../README.md) to generate certificates and set `CERTHUB_LAB_PFX_PASSWORD`. Reuse an existing generated set if it's still valid. Run from the repository root with the base Compose file; if another override is running, stop it first using the same files it was started with.

```bash
docker compose -f lab/compose.yaml config --quiet
docker compose -f lab/compose.yaml up --build -d
docker compose -f lab/compose.yaml logs tls-server
```

```bash
curl \
  --verbose \
  --cacert lab/certificates/generated/certhub-lab-root-ca.cert.pem \
  https://localhost:8443/
```

## Evidence

Recorded on 7 October 2026. curl negotiated TLS 1.3, validated the certificate against the lab CA, matched `localhost` and received HTTP `200` with `Hello World!`.

```text
* Host localhost:8443 was resolved.
* IPv6: ::1
* IPv4: 127.0.0.1
*   Trying [::1]:8443...
* connect to ::1 port 8443 from ::1 port 51698 failed: Connection refused
*   Trying 127.0.0.1:8443...
* Connected to localhost (127.0.0.1) port 8443
...
* SSL connection using TLSv1.3 / AEAD-AES256-GCM-SHA384 / [blank] / UNDEF
* Server certificate:
*  subject: CN=localhost
*  start date: Oct  7 04:38:12 2026 GMT
*  expire date: Jan  5 04:38:12 2027 GMT
*  subjectAltName: host "localhost" matched cert's "localhost"
*  issuer: CN=CertHub Lab Root CA
*  SSL certificate verify ok.
...
< HTTP/2 200 
< content-type: text/plain; charset=utf-8
< date: Wed, 07 Oct 2026 08:32:38 GMT
< server: Kestrel
< 
* Connection #0 to host localhost left intact
Hello World!
```

The refused IPv6 connection is expected: Compose publishes the port on `127.0.0.1` only, so curl falls back to IPv4. That failure happens at TCP, before TLS starts.

## Cleanup

```bash
docker compose -f lab/compose.yaml down
```
