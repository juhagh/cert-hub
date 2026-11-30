# 04 Expired server certificate

## Purpose

Show an expired server certificate being rejected, with CertHub keeping the certificate details and identifying expiry as its own finding. Then fix it by restoring a valid certificate.

## Setup

- **Server:** `CertHub.Lab.Server` in Docker at `https://localhost:8443`, using the expired-certificate override.
- **Clients:** curl and the CertHub API, both on the host.
- **Server certificate:** `localhost-expired.pfx`, issued by the lab CA with `DNS:localhost`, valid from two days before generation until one day before. The valid `localhost.pfx` is left untouched.
- **Trust:** curl uses `--cacert`; CertHub uses custom-root trust with the same CA. The machine's trust store is unchanged.
- **Authentication:** server only.

The generator starts the CA's validity seven days before generation so the expired certificate's window falls inside it. Run the scenario while the CA is still valid.

## Expected result

- The CA is trusted and the hostname matches, so expiry is the only problem.
- TCP connects.
- curl rejects the certificate, sends no HTTP request and exits with code `60`.
- CertHub returns a report with DNS and TCP `Passed`, and TLS authentication and certificate validation `Failed`.
- Findings include `CERT_EXPIRED`, `CERT_CHAIN_INVALID` and `TLS_AUTHENTICATION_FAILED`, and no `CERT_HOSTNAME_MISMATCH` or `CERT_NOT_YET_VALID`.
- The report keeps the certificate's details, with `notAfter` earlier than `trustContext.evaluationTime`.

## Run

Run from the repository root.

### 1. Prepare the certificates

If you haven't already, generate a set as described in the [lab setup guide](../README.md):

```bash
dotnet run --file lab/tools/GenerateCertificates.cs -- lab/certificates/generated
```

This creates both `localhost.pfx` and `localhost-expired.pfx`, with the same key and hostname but different validity windows, and one PFX password for both. Set it as `CERTHUB_LAB_PFX_PASSWORD`. Reuse an existing set rather than regenerating.

Optionally, inspect and verify the expired certificate with OpenSSL:

```bash
openssl x509 \
  -in lab/certificates/generated/localhost-expired.cert.pem \
  -noout -subject -issuer -dates -ext subjectAltName
```

```bash
openssl verify \
  -CAfile lab/certificates/generated/certhub-lab-root-ca.cert.pem \
  -purpose sslserver \
  -verify_hostname localhost \
  lab/certificates/generated/localhost-expired.cert.pem
```

Expect a non-zero exit with `error 10 at 0 depth lookup: certificate has expired`.

### 2. Apply the expired-certificate override

[`lab/compose.expired.yaml`](../compose.expired.yaml) mounts `./certificates/generated/localhost-expired.pfx` read-only at the container's usual `/certificates/localhost.pfx` path, with `create_host_path: false`. The server configuration doesn't change; only the certificate does.

```bash
docker compose \
  -f lab/compose.yaml \
  -f lab/compose.expired.yaml \
  config --quiet

docker compose \
  -f lab/compose.yaml \
  -f lab/compose.expired.yaml \
  up --build -d

docker compose \
  -f lab/compose.yaml \
  -f lab/compose.expired.yaml \
  logs tls-server
```

### 3. Check with curl

```bash
curl \
  --verbose \
  --noproxy '*' \
  --cacert lab/certificates/generated/certhub-lab-root-ca.cert.pem \
  https://localhost:8443/

echo $?
```

Don't use `--insecure`; it turns off the validation this scenario is testing.

### 4. Check with CertHub

Development already allows `localhost:8443`. Configure custom-root trust through User Secrets:

```bash
dotnet user-secrets set "TlsProbe:TrustMode" "CustomRoots" --project src/CertHub.Api
dotnet user-secrets set "TlsProbe:TrustConfigurationId" "certhub-lab" --project src/CertHub.Api
dotnet user-secrets set "TlsProbe:RootCertificatePaths:0" \
  "$(pwd)/lab/certificates/generated/certhub-lab-root-ca.cert.pem" \
  --project src/CertHub.Api
```

See the [API guide](../../docs/api/tls-diagnostics.md#local-lab-settings-with-user-secrets) for how these settings are loaded.

Start or restart the API:

```bash
dotnet run --project src/CertHub.Api/CertHub.Api.csproj --launch-profile https
```

In another terminal:

```bash
curl --silent --show-error --noproxy '*' \
  -X POST https://localhost:7297/diagnostics/tls \
  -H 'Content-Type: application/json' \
  -d '{"hostname":"localhost","port":8443}' \
  -w '\nHTTP status: %{http_code}\n'
```

If curl can't validate the API's own certificate, run `dotnet dev-certs https --trust` and restart the API. That certificate secures curl's connection to the API; the probe's trust settings apply to its connection to the lab.

## Evidence

Recorded on 25 October 2026.

### Certificate inspection

```text
subject=CN=localhost
issuer=CN=CertHub Lab Root CA
notBefore=Oct 10 00:00:00 2026 GMT
notAfter=Oct 11 00:00:00 2026 GMT
X509v3 Subject Alternative Name:
    DNS:localhost
```

### Offline verification

```text
CN=localhost
error 10 at 0 depth lookup: certificate has expired
error lab/certificates/generated/localhost-expired.cert.pem: verification failed
```

Depth `0` is the server certificate.

### curl

curl connected over IPv4 and rejected the certificate before sending a request:

```text
* Connected to localhost (127.0.0.1) port 8443
* SSL certificate problem: certificate has expired
curl: (60) SSL certificate problem: certificate has expired
```

`echo $?` returned `60`.

### CertHub report

Report at 06:09:16 UTC, returned with HTTP `200`:

```json
{
    "hostname": "localhost",
    "port": 8443,
    "attemptedAt": "2026-10-25T06:09:16.838215+00:00",
    "dnsResolution": "Passed",
    "tcpConnection": "Passed",
    "tlsAuthentication": "Failed",
    "certificateValidation": "Failed",
    "connection": {
        "remoteIpAddress": "127.0.0.1",
        "tcpConnectDuration": "00:00:00.0045670",
        "tlsProtocol": null,
        "cipherSuite": null,
        "applicationProtocol": null
    },
    "certificate": {
        "subject": "CN=localhost",
        "issuer": "CN=CertHub Lab Root CA",
        "notBefore": "2026-10-10T00:00:00+00:00",
        "notAfter": "2026-10-11T00:00:00+00:00",
        "sha256Fingerprint": "44CF779C9CF402E414F350902FA4A99363DF2286CF1CDEC6BB0DA827676C05EE"
    },
    "trustContext": {
        "mode": "CustomRoots",
        "configurationId": "certhub-lab",
        "rootSha256Fingerprints": [
            "5F638845C47C2BD0E050D4D2DD5CE290A2CC8707F22A8D0D431C6BBB997BB750"
        ],
        "evaluationTime": "2026-10-25T06:09:16.838215+00:00"
    },
    "findings": [
        {
            "code": "TCP_CONNECTION_FAILED",
            "message": "::1 - ConnectionRefused: Connection refused"
        },
        {
            "code": "CERT_EXPIRED",
            "message": "The server certificate has expired."
        },
        {
            "code": "CERT_CHAIN_INVALID",
            "message": "Chain validation failed under the configured policy. [NotTimeValid: An expired certificate was detected.]"
        },
        {
            "code": "TLS_AUTHENTICATION_FAILED",
            "message": "The remote certificate was rejected by the provided RemoteCertificateValidationCallback."
        }
    ]
}
```

The report shows custom-root trust, keeps the expired certificate's details, and gives `CERT_EXPIRED` alongside the platform's `NotTimeValid` chain status. There's no hostname or not-yet-valid finding, so expiry is clearly the only problem. The `::1` finding is the IPv6 attempt; TCP passed over IPv4.

This run predates the current TLS failure message format, which prefixes the exception type (see [TLS failure messages](../../docs/api/tls-diagnostics.md#tls-authentication-failure-details)).

## Resolution

Deploy a replacement certificate that's currently valid, then check it again, confirming the hostname and chain as well as the dates.

In the lab, stop the override and go back to the valid `localhost.pfx`:

```bash
docker compose \
  -f lab/compose.yaml \
  -f lab/compose.expired.yaml \
  down

docker compose -f lab/compose.yaml up -d
```

Leave the API's trust settings as they are and repeat the request from step 4.

### Recovery: 25 October 2026

At 06:28:50 UTC, with the same trust configuration and root fingerprint, all four stages passed and only the IPv6 finding remained:

```json
{
  "hostname": "localhost",
  "port": 8443,
  "attemptedAt": "2026-10-25T06:28:50.354207+00:00",
  "dnsResolution": "Passed",
  "tcpConnection": "Passed",
  "tlsAuthentication": "Passed",
  "certificateValidation": "Passed",
  "connection": {
    "remoteIpAddress": "127.0.0.1",
    "tcpConnectDuration": "00:00:00.0047342",
    "tlsProtocol": "Tls12",
    "cipherSuite": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "applicationProtocol": null
  },
  "certificate": {
    "subject": "CN=localhost",
    "issuer": "CN=CertHub Lab Root CA",
    "notBefore": "2026-10-07T04:38:12+00:00",
    "notAfter": "2027-01-05T04:38:12+00:00",
    "sha256Fingerprint": "80E68459EEE4DC63E177B92F7F45FFA518B3FC9A6F99493FE3EACC29AA65C421"
  },
  "trustContext": {
    "mode": "CustomRoots",
    "configurationId": "certhub-lab",
    "rootSha256Fingerprints": [
      "5F638845C47C2BD0E050D4D2DD5CE290A2CC8707F22A8D0D431C6BBB997BB750"
    ],
    "evaluationTime": "2026-10-25T06:28:50.354207+00:00"
  },
  "findings": [
    {
      "code": "TCP_CONNECTION_FAILED",
      "message": "::1 - ConnectionRefused: Connection refused"
    }
  ]
}
```

HTTP status: `200`.

The fingerprint changed from `44CF…` to `80E6…`, which confirms the server is now presenting the replacement certificate. This is exactly the "has the renewed certificate actually been loaded?" check from an incident.

## Cleanup

After recovery the base configuration is running:

```bash
docker compose -f lab/compose.yaml down
```

If you stop before recovery, include the override:

```bash
docker compose \
  -f lab/compose.yaml \
  -f lab/compose.expired.yaml \
  down
```

Compose needs `CERTHUB_LAB_PFX_PASSWORD` set for every command, including `down`.

If you added the trust settings only for this scenario, remove them:

```bash
dotnet user-secrets remove "TlsProbe:TrustMode" --project src/CertHub.Api
dotnet user-secrets remove "TlsProbe:TrustConfigurationId" --project src/CertHub.Api
dotnet user-secrets remove "TlsProbe:RootCertificatePaths:0" --project src/CertHub.Api
```

Restart the API for the change to take effect. Generated certificates stay in place for later runs.
