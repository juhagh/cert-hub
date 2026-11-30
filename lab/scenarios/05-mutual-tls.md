# 05 Mutual TLS

## Purpose

Show that server validation and client-certificate acceptance are separate decisions. The same mTLS server is called with no client certificate, a trusted client certificate and a client certificate from a different CA, first with curl and then through CertHub.

The CertHub part also shows the probe's limit: it can present a client certificate, but because it sends no application data, it can't see whether the server accepted it.

## Setup

Follow [lab setup steps 1 and 2](../README.md) to generate a complete certificate set and export `CERTHUB_LAB_PFX_PASSWORD`. Run commands from the repository root.

- **Endpoint:** `https://localhost:8443/`, IPv4 loopback only.
- **Server certificate:** `localhost.pfx`, issued by the lab CA with `DNS:localhost`.
- **Client trust:** curl trusts the lab CA through `--cacert`.
- **Server trust:** the lab server validates client certificates against the mounted lab CA.
- **Client certificate:** `client.pfx`, issued by the same CA, with client-authentication usage and its own key.
- Revocation checking and automatic issuer downloads are off.

The server checks the client chain only; there's no user mapping or authorization. Never mount the CA key or client credentials into the server.

## Enable mTLS

```bash
docker compose \
  -f lab/compose.yaml \
  -f lab/compose.mtls.yaml \
  config --quiet

docker compose \
  -f lab/compose.yaml \
  -f lab/compose.mtls.yaml \
  up --build -d

docker compose \
  -f lab/compose.yaml \
  -f lab/compose.mtls.yaml \
  logs tls-server
```

The override sets `LabTls__RequireClientCertificate=true` and `LabTls__ClientTrustRootPath=/certificates/client-trust-root.cert.pem`, mounts the public CA certificate read-only at that path, and keeps the valid server PFX from the base file. Check the logs to confirm the server loaded both files.

## Expected results

| Client certificate | Expected | Recorded with curl on macOS |
|---|---|---|
| None | Request rejected | Empty reply, curl error `52` |
| Issued by the lab CA | Request succeeds | HTTP `200`, `Hello World!`, exit `0` |
| Issued by a different CA | Request rejected | Empty reply, curl error `52` |

In all three cases curl validates the server against the same lab CA; only the client certificate changes.

## 1. No client certificate

```bash
curl --verbose --http1.1 --noproxy '*' \
  --cacert lab/certificates/generated/certhub-lab-root-ca.cert.pem \
  https://localhost:8443/
echo $?
```

Recorded on 28 October 2026 with curl 8.7.1 on macOS (selected lines):

```text
TLS handshake, Request CERT (13):
SSL certificate verify ok.
> GET / HTTP/1.1
* Request completely sent off
* Empty reply from server
curl: (52) Empty reply from server
52
```

The server asked for a certificate, curl had none to send, and the handshake still completed from curl's side. The rejection only showed up when curl sent its GET and the server closed the connection. This is the behaviour that matters for section 4.

## 2. Trusted client certificate

```bash
curl --verbose --http1.1 --noproxy '*' \
  --cacert lab/certificates/generated/certhub-lab-root-ca.cert.pem \
  --cert-type P12 \
  --cert lab/certificates/generated/client.pfx \
  --pass "$CERTHUB_LAB_PFX_PASSWORD" \
  https://localhost:8443/
echo $?
```

The generator uses the same PFX password for the server and client bundles. Pass it explicitly: with this curl build, omitting `--pass` gives error `58` (couldn't load the PFX) rather than a prompt.

Recorded:

```text
TLS handshake, Request CERT (13):
SSL certificate verify ok.
> GET / HTTP/1.1
< HTTP/1.1 200 OK
Hello World!
```

Exit code `0`. The trace showed curl sending its certificate and CertificateVerify, and with client certificates mandatory, the `200` confirms mutual authentication succeeded.

Optionally, verify the client certificate offline:

```bash
openssl verify \
  -CAfile lab/certificates/generated/certhub-lab-root-ca.cert.pem \
  -purpose sslclient \
  lab/certificates/generated/client.cert.pem
```

Expected: `OK`.

## 3. Client certificate from a different CA

Generate a second, independent certificate set in a temporary directory, using the same PFX password so the existing environment variable works for both:

```bash
untrusted_client_trial_dir="$(mktemp -d)"
dotnet run --file lab/tools/GenerateCertificates.cs -- \
  "$untrusted_client_trial_dir/generated"
```

Leave the server running with its original certificate and trust root, and present only the second set's client PFX:

```bash
curl --verbose --http1.1 --noproxy '*' \
  --cacert lab/certificates/generated/certhub-lab-root-ca.cert.pem \
  --cert-type P12 \
  --cert "$untrusted_client_trial_dir/generated/client.pfx" \
  --pass "$CERTHUB_LAB_PFX_PASSWORD" \
  https://localhost:8443/
echo $?
```

Recorded:

```text
SSL certificate verify ok.
> GET / HTTP/1.1
* Request completely sent off
* Empty reply from server
curl: (52) Empty reply from server
```

curl sent its certificate and CertificateVerify, but the server rejected it. Both CAs are named `CertHub Lab Root CA`, yet their keys differ, so the server only trusts certificates from the first one.

An empty reply on its own doesn't say why a request failed. Here the only thing that changed was the client certificate's issuer, which pins the cause down. Alerts and curl error codes vary by platform and TLS backend.

## 4. CertHub and the visibility limit

Recorded on macOS on 10 November 2026 with a new certificate set. The probe negotiated TLS 1.2; curl 8.7.1 uses TLS 1.3 by default, so the direct curl comparison below is pinned to TLS 1.2 to match.

### With a trusted client certificate configured

Keep the mTLS lab running. In the terminal that will start the API:

```bash
dotnet user-secrets set "TlsProbe:TrustMode" "CustomRoots" --project src/CertHub.Api
dotnet user-secrets set "TlsProbe:TrustConfigurationId" "certhub-lab" --project src/CertHub.Api
dotnet user-secrets set "TlsProbe:RootCertificatePaths:0" \
  "$(pwd)/lab/certificates/generated/certhub-lab-root-ca.cert.pem" \
  --project src/CertHub.Api
dotnet user-secrets set "TlsProbe:ClientCertificatePath" \
  "$(pwd)/lab/certificates/generated/client.pfx" \
  --project src/CertHub.Api

export TlsProbe__ClientCertificatePassword="${CERTHUB_LAB_PFX_PASSWORD:?Set the lab PFX password first}"

dotnet run --project src/CertHub.Api/CertHub.Api.csproj --launch-profile https
```

The `export` reuses the lab password without putting it in shell history; it must be set in the API's terminal. The [API guide](../../docs/api/tls-diagnostics.md) has PowerShell equivalents.

From a second terminal:

```bash
curl --silent --show-error --http1.1 --noproxy '*' \
  -X POST https://localhost:7297/diagnostics/tls \
  -H 'Content-Type: application/json' \
  -d '{"hostname":"localhost","port":8443}' \
  -w '\nHTTP status: %{http_code}\n'
```

Recorded: HTTP `200`, all four stages `Passed`, `CustomRoots` trust with ID `certhub-lab`, `Tls12`, cipher `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`.

### Without a client certificate

Stop the API, remove the client certificate and restart:

```bash
dotnet user-secrets remove "TlsProbe:ClientCertificatePath" --project src/CertHub.Api
unset TlsProbe__ClientCertificatePassword

dotnet run --project src/CertHub.Api/CertHub.Api.csproj --launch-profile https
```

Leave server trust and the mTLS lab as they are, and repeat the request.

Recorded: HTTP `200`, all four stages `Passed`, `Tls12`, and the same server and root fingerprints as before.

The two reports are the same. Like curl in section 1, the probe's handshake completes without a client certificate, and the server's rejection only comes on the first request, which the probe never sends.

### Direct comparison with curl at TLS 1.2

Without a client certificate:

```bash
curl --verbose --http1.1 --tlsv1.2 --tls-max 1.2 --noproxy '*' \
  --cacert lab/certificates/generated/certhub-lab-root-ca.cert.pem \
  https://localhost:8443/
echo $?
```

Recorded: server verification succeeded and the TLS 1.2 handshake completed, but the GET got an empty reply. Exit code `52`.

With the trusted client PFX:

```bash
curl --verbose --http1.1 --tlsv1.2 --tls-max 1.2 --noproxy '*' \
  --cacert lab/certificates/generated/certhub-lab-root-ca.cert.pem \
  --cert-type P12 \
  --cert lab/certificates/generated/client.pfx \
  --pass "$CERTHUB_LAB_PFX_PASSWORD" \
  https://localhost:8443/
echo $?
```

Recorded: curl sent CertificateVerify, the server returned HTTP `200` with `Hello World!`, exit code `0`.

| 10 November 2026 | Client certificate | TLS | Result |
|---|---|---|---|
| CertHub | Trusted PFX configured | 1.2 | HTTP `200`, all stages `Passed` |
| CertHub | None | 1.2 | HTTP `200`, all stages `Passed` |
| curl | None | 1.2 (pinned) | Empty reply, exit `52` |
| curl | Trusted PFX | 1.2 (pinned) | HTTP `200`, `Hello World!`, exit `0` |

CertHub's `200` means a report was produced; curl's `200` is the server's response to an application request. Only the second shows whether the client certificate was accepted.

### Restore the client certificate

Stop the API, restore the client path and password, and restart:

```bash
dotnet user-secrets set "TlsProbe:ClientCertificatePath" \
  "$(pwd)/lab/certificates/generated/client.pfx" \
  --project src/CertHub.Api
export TlsProbe__ClientCertificatePassword="${CERTHUB_LAB_PFX_PASSWORD:?Set the lab PFX password first}"
dotnet run --project src/CertHub.Api/CertHub.Api.csproj --launch-profile https
```

Repeat the request. The final recorded report, at `2026-11-10T11:29:40.417431+00:00`, returned HTTP `200` with all four stages `Passed` (excerpt):

```json
{
  "dnsResolution": "Passed",
  "tcpConnection": "Passed",
  "tlsAuthentication": "Passed",
  "certificateValidation": "Passed",
  "connection": {
    "remoteIpAddress": "127.0.0.1",
    "tlsProtocol": "Tls12",
    "cipherSuite": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
  },
  "certificate": {
    "sha256Fingerprint": "C4FC2F0146E531CE98A6B6B4C4164D46CE5EFEF9A918438ADB49B52A789C8905"
  },
  "trustContext": {
    "mode": "CustomRoots",
    "configurationId": "certhub-lab",
    "rootSha256Fingerprints": [
      "59F582D34ED85989AFA861D336C80E7292C2E5F0587E4822546E6AB31749D0FC"
    ]
  }
}
```

The full report also contained the usual IPv6 `TCP_CONNECTION_FAILED` finding.

## Takeaways

- With a trusted client certificate the server accepted the request; with a missing or untrusted one it rejected it. Server trust stayed the same throughout.
- A completed handshake doesn't mean the server accepted the client. curl only found out on its first request, and CertHub, which sends no request, can't find out at all.
- The integration tests close this gap in a controlled way: their loopback server records the client certificate fingerprint it authenticated, so presentation, acceptance and rejection are all verified automatically.

## Cleanup

Stop the API with Ctrl+C. If you set the client certificate only for this scenario, remove it:

```bash
dotnet user-secrets remove "TlsProbe:ClientCertificatePath" --project src/CertHub.Api
unset TlsProbe__ClientCertificatePassword
```

Remove `TlsProbe:ClientCertificatePassword` from User Secrets too if you set it there. The [lab setup guide](../README.md#cleanup-and-regeneration) covers removing the custom-root settings. Restart the API after changes.

Stop the mTLS lab while `CERTHUB_LAB_PFX_PASSWORD` is still set:

```bash
docker compose \
  -f lab/compose.yaml \
  -f lab/compose.mtls.yaml \
  down
```

Delete the temporary second certificate set when you're done with it.

To return to ordinary server TLS:

```bash
docker compose -f lab/compose.yaml up -d
```

The valid-server curl check from [scenario 01](01-valid-server-tls.md) should return HTTP `200` again. Stop with `docker compose -f lab/compose.yaml down` when finished.
