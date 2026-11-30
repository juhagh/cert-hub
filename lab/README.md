# CertHub TLS lab

A local Docker lab for reproducing TLS failures and checking what CertHub reports for each one. You start with a valid server certificate, switch to an expired one, and compare curl's result with CertHub's diagnostic report. Further scenarios cover an untrusted CA, hostname mismatch, mutual TLS and ALPN.

The lab uses its own generated certificate authority. Nothing is added to your machine's trust store.

## Prerequisites

- .NET 10 SDK, for the certificate generator and the API
- Docker with Compose v2, with the engine running
- curl (`curl.exe` in PowerShell)
- An interactive terminal, for hidden password entry
- Optional: OpenSSL, for independent certificate checks

```bash
dotnet --version
docker compose version
curl --version
```

The generator uses .NET cryptography APIs directly, with no Bash or OpenSSL dependency, and has code paths for macOS, Linux and Windows. It has been tested on macOS.

Run all commands from the repository root. Multiline commands use Bash/zsh syntax; PowerShell alternatives are given where they differ.

## 1. Generate the certificates

```bash
dotnet run --file lab/tools/GenerateCertificates.cs -- lab/certificates/generated
```

The single argument is the output directory. Its parent must exist, and the tool refuses to run if the output path already exists, so it never overwrites earlier lab material.

Files are written to a staging directory next to the output path and moved into place only after every file is written and verified. If a run fails, the tool cleans up staging and reports any problem doing so. After a forced termination, check for a leftover staging directory and delete it; don't commit it.

`lab/certificates/generated/` is ignored by Git and excluded from the Docker build context. If you write output anywhere else, keep it outside the repository.

### Password prompts

The tool asks for two passwords, each entered twice:

| Password | Protects | Used again for |
|---|---|---|
| PFX bundle password | `localhost.pfx`, `localhost-expired.pfx` and `client.pfx` | `CERTHUB_LAB_PFX_PASSWORD` for Compose |
| Standalone key password | The encrypted PEM private keys for the CA, server and client | Decrypting those keys for inspection or signing |

Input is hidden and Backspace works. Redirected input is rejected. Neither password is printed or written to any file.

### Generated files

| File | Purpose |
|---|---|
| `certhub-lab-root-ca.cert.pem` | Public CA certificate, given to clients for explicit trust |
| `certhub-lab-root-ca.key.pem` | Encrypted CA signing key |
| `localhost.key.pem` | Encrypted server private key, shared by both server certificates |
| `localhost.csr.pem` | Certificate signing request for `localhost` |
| `localhost.cert.pem` | Valid server certificate |
| `localhost-expired.cert.pem` | Expired server certificate |
| `localhost.pfx` | Valid server certificate and key, for the container |
| `localhost-expired.pfx` | Expired server certificate and key, for the container |
| `client.cert.pem` | Client certificate for mTLS |
| `client.key.pem` | Encrypted client private key |
| `client.pfx` | Client certificate and key, for curl and the CertHub probe |

Validity periods are relative to the generation time:

| Certificate | Starts | Ends |
|---|---|---|
| Lab CA | 7 days before | 365 days after |
| Valid server | 5 minutes before | 90 days after |
| Expired server | 2 days before | 1 day before |
| Client | 5 minutes before | 90 days after |

Both server certificates have `DNS:localhost`, server-authentication usage and `CA:FALSE`, with separate serial numbers. The client certificate has its own key, client-authentication usage and `CA:FALSE`.

Before writing, the tool reloads each PFX with its password, confirms the private key is present and compares fingerprints with the originals. It also decrypts each PEM key and compares public keys. Chain and hostname validation are exercised by the live checks below.

On macOS and Linux, the output directory is created with mode `700` and private keys with `600`. The CA certificate and the two server PFX files are set to `644` so the container's non-root user can read them, even under `umask 077`. Client files stay at `600` because they're only used on the host. Windows uses inherited permissions.

These keys are for this lab only. Don't commit them or reuse them anywhere else.

## 2. Set the PFX password

In the terminal you'll use for Compose:

```bash
printf 'Lab PFX export password: '
read -r -s CERTHUB_LAB_PFX_PASSWORD
printf '\n'
export CERTHUB_LAB_PFX_PASSWORD
```

This keeps the password out of the screen and shell history. Use the PFX bundle password, not the PEM key password. The variable configures the lab server, not CertHub's trust. Repeat this in any new terminal.

PowerShell:

```powershell
$pfxSecret = Read-Host 'Lab PFX export password' -AsSecureString
$env:CERTHUB_LAB_PFX_PASSWORD = [System.Net.NetworkCredential]::new('', $pfxSecret).Password
Remove-Variable pfxSecret
```

## 3. Start and verify valid TLS

```bash
docker compose -f lab/compose.yaml config --quiet
docker compose -f lab/compose.yaml up --build -d
docker compose -f lab/compose.yaml logs tls-server
```

Verify with curl, trusting the lab CA explicitly:

```bash
curl --verbose --noproxy '*' \
  --cacert lab/certificates/generated/certhub-lab-root-ca.cert.pem \
  https://localhost:8443/
```

Expected: certificate verification succeeds, `localhost` matches, and the server returns HTTP `200` with `Hello World!`.

The port is published on IPv4 only, so curl may report a refused connection to `::1` before connecting to `127.0.0.1`. That's a TCP fallback, unrelated to TLS.

## 4. Inspect the target through CertHub

The API runs on the host, and Development already allows `localhost:8443`. Point the probe at the lab CA through User Secrets:

```bash
dotnet user-secrets set "TlsProbe:TrustMode" "CustomRoots" --project src/CertHub.Api
dotnet user-secrets set "TlsProbe:TrustConfigurationId" "certhub-lab" --project src/CertHub.Api
dotnet user-secrets set "TlsProbe:RootCertificatePaths:0" \
  "$(pwd)/lab/certificates/generated/certhub-lab-root-ca.cert.pem" \
  --project src/CertHub.Api
```

PowerShell, for the root path:

```powershell
$labRootCertificate = (Resolve-Path 'lab/certificates/generated/certhub-lab-root-ca.cert.pem').Path
dotnet user-secrets set "TlsProbe:RootCertificatePaths:0" "$labRootCertificate" --project src/CertHub.Api
```

The project already has a `UserSecretsId`. User Secrets load automatically in Development and aren't encrypted. Environment variables and command-line arguments override them.

Start the API:

```bash
dotnet dev-certs https --trust
dotnet run --project src/CertHub.Api/CertHub.Api.csproj --launch-profile https
```

In another terminal:

```bash
curl --silent --show-error --http1.1 --noproxy '*' \
  -X POST https://localhost:7297/diagnostics/tls \
  -H 'Content-Type: application/json' \
  -d '{"hostname":"localhost","port":8443}' \
  -w '\nHTTP status: %{http_code}\n'
```

Expected: HTTP `200`, all four stages `Passed`, `CustomRoots` trust and the certificate details. A `TCP_CONNECTION_FAILED` finding for `::1` may appear even though the TCP stage passed over IPv4.

Two separate TLS connections are involved: curl to the API on port `7297`, using the ASP.NET Core development certificate, and the probe to the lab on port `8443`, using the lab CA. `--http1.1` avoids an HTTP/2 connection-shutdown issue seen with curl on macOS; it doesn't affect the probe.

A `200` from the API means a report was produced. The stage outcomes describe the target. See the [API guide](../docs/api/tls-diagnostics.md) for the full response format.

## 5. Switch to the expired certificate

Keep the same password and trust settings, and apply the override:

```bash
docker compose \
  -f lab/compose.yaml \
  -f lab/compose.expired.yaml \
  config --quiet

docker compose \
  -f lab/compose.yaml \
  -f lab/compose.expired.yaml \
  up -d
```

Repeat the curl check from step 3, then run `echo $?`. Expected: `certificate has expired` and exit code `60`.

Repeat the API request from step 4. Expected: DNS and TCP `Passed`, TLS authentication and certificate validation `Failed`, and findings including `CERT_EXPIRED`, `CERT_CHAIN_INVALID` and `TLS_AUTHENTICATION_FAILED`. The expired certificate's details are still in the report.

## 6. Restore the valid certificate

```bash
docker compose \
  -f lab/compose.yaml \
  -f lab/compose.expired.yaml \
  down

docker compose -f lab/compose.yaml up -d
```

Repeat the API request with the same trust settings. All four stages pass again, showing that replacing the certificate fixed the failure.

## 7. Try mutual TLS

The [mutual TLS scenario](scenarios/05-mutual-tls.md) makes client certificates mandatory through `compose.mtls.yaml`, then compares no client certificate, a trusted one and one from a different CA. It also shows where CertHub's report stops: the probe can present a client certificate, but it can't see whether the server accepted it.

## 8. Observe ALPN negotiation

The [ALPN scenario](scenarios/06-alpn-negotiation.md) changes the probe's protocol offers. Offering `h2` and `http/1.1` selects `h2`, offering only `http/1.1` selects `http/1.1`, offering nothing completes TLS with no application protocol, and offering an unsupported protocol fails the handshake.

## Cleanup and regeneration

Stop the lab:

```bash
docker compose -f lab/compose.yaml down
```

If the expired or mTLS override is running, include that override file in the `down` command. Compose needs `CERTHUB_LAB_PFX_PASSWORD` set for every command, including `down`.

Stop the API with Ctrl+C, then remove the lab settings if you added them only for this walkthrough:

```bash
dotnet user-secrets remove "TlsProbe:TrustMode" --project src/CertHub.Api
dotnet user-secrets remove "TlsProbe:TrustConfigurationId" --project src/CertHub.Api
dotnet user-secrets remove "TlsProbe:RootCertificatePaths:0" --project src/CertHub.Api
unset CERTHUB_LAB_PFX_PASSWORD
```

In PowerShell, use `Remove-Item Env:CERTHUB_LAB_PFX_PASSWORD` in place of `unset`, and `$LASTEXITCODE` in place of `echo $?`. Restart the API afterwards; with no other overrides it returns to system trust.

To regenerate, stop the lab and move the existing generated directory out of the repository first. A new run creates a new CA, so any copies of the old CA certificate must be replaced too.

## Scenarios

- [01 Valid server TLS](scenarios/01-valid-server-tls.md)
- [02 Untrusted certificate authority](scenarios/02-untrusted-ca.md)
- [03 Hostname mismatch](scenarios/03-hostname-mismatch.md)
- [04 Expired server certificate and recovery](scenarios/04-expired-server-certificate.md)
- [05 Mutual TLS](scenarios/05-mutual-tls.md)
- [06 ALPN negotiation](scenarios/06-alpn-negotiation.md)

Each scenario includes output recorded on macOS. Dates and fingerprints will differ for your generated certificates.

## Earlier OpenSSL generator

`lab/scripts/generate-certificates.sh` is the original Bash and OpenSSL workflow, kept for reference. It doesn't create the client credentials needed for the mTLS scenario, so use the .NET generator above.
