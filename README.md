[CertRobo](https://github.com/aliceactually/certrobo)
===========

CertRobo is a standalone Certificate Authority (CA) and certificate issuance portal written using ASP.NET Core 10.0 and Blazor Server.
It manages local users, roles, and domain issuance policies internally, protects its CA signing key at rest, issues RSA and ECDSA leaf certificates, and publishes signed X.509 v2 CRLs without requiring Active Directory or AD CS.

## System requirements

* Linux (Rocky Linux 10 / RHEL 10 or Ubuntu 26.04 LTS, `x86_64` or `aarch64`), macOS, or Windows Server
  *(Note: Linux deployment procedures below were live-verified on Rocky Linux 10.2 and Ubuntu 26.04.1 LTS on both `x86_64` and `aarch64`; standalone Debian was not separately validated.)*
* ASP.NET Core 10.0 Runtime (`aspnetcore-runtime-10.0`) for framework-dependent builds, and ICU globalisation libraries (`libicu` on Rocky/RHEL; installed automatically as a runtime dependency on Ubuntu 26.04)
* Reverse proxy such as `nginx` (recommended for Linux production deployments)
* Windows requires OpenSSL be included in the user's PATH for unit tests to complete, CertRobo has been tested with Shining Light OpenSSL (https://slproweb.com/products/Win32OpenSSL.html) on Windows Server 2025.

---

## Building release packages

From a clean checkout without local keys or configuration, run `pwsh ./scripts/publish-all.ps1`. It produces self-contained ZIPs for Windows, macOS and Linux on x64 and ARM64 in `../certrobo-release`, outside the source tree. It refuses to overwrite existing archives unless `-Force` (aliases `-f` and `--force`) is supplied. Only the selected targets are replaced, after each replacement ZIP has been built successfully. To build selected targets, pass `-RuntimeIdentifiers linux-x64,linux-arm64`; use `-OutputDirectory` to select another directory outside the checkout. Compression defaults to `Optimal`; use `-CompressionLevel Fastest` to shorten packaging time at the cost of larger archives, or `-CompressionLevel NoCompression` to store files without deflating them. Packaging prints its elapsed time and archive size for each target. A .NET 10 SDK and PowerShell are required on the build machine. Self-contained releases must be rebuilt when the bundled .NET runtime needs security updates.

To attach packages to a release, create a GitHub release for a tag whose commit includes the publisher, then run **Build release packages** in GitHub Actions with that tag. The workflow builds all six archives, smoke-tests the Linux x64 archive, and uploads them and `SHA256SUMS.txt`. It refuses to replace existing assets; if an upload is interrupted, remove any partial package assets from the release before retrying. Packages for other targets are cross-published, not smoke-tested by this workflow. On Linux or macOS, set the executable bit after unzipping (`chmod +x CertRobo`).

---

## Linux Production Deployment Guide (Rocky Linux 10 & Ubuntu 26.04 LTS)

### 1. Install Runtime and Reverse Proxy Dependencies

**Rocky Linux 10 / RHEL 10 (`x86_64` or `aarch64`):**

```bash
sudo dnf install -y aspnetcore-runtime-10.0 libicu nginx unzip openssl policycoreutils-python-utils
```

> **Note:** On minimal Enterprise Linux installations, `libicu` is not installed by default and is required by .NET for internationalisation and IDN/RegionInfo validation.

**Ubuntu 26.04 LTS (`x86_64` or `aarch64`):**

```bash
sudo apt-get update
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y aspnetcore-runtime-10.0 nginx unzip openssl ca-certificates
```

> **Note:** On Ubuntu 26.04 LTS, the versioned ICU library package is pulled in automatically as a dependency of `dotnet-runtime-10.0` (there is no unversioned `libicu` apt package).

### 2. Publish, Transfer, and Stage the Application

**Prebuilt release:** Download the `CertRobo-linux-x64.zip` or `CertRobo-linux-arm64.zip` asset from [GitHub Releases](https://github.com/aliceactually/certrobo/releases) and copy it to `/tmp/certrobo-linux.zip` on the target. Verify it against the release's `SHA256SUMS.txt`. These archives include the .NET runtime; the runtime package above is only required for framework-dependent builds. Other OS dependencies such as ICU are still required.

**Build from source:** On your build machine, publish outside the source tree into a clean architecture-specific output directory (`linux-x64` for `x86_64` hosts or `linux-arm64` for `aarch64` hosts), package without macOS/extended attributes, and copy the archive to `/tmp/certrobo-linux.tar.gz` on the target host. Keeping build outputs outside the source tree prevents a later publish from bundling the other architecture's output as application content:

```bash
# For x86_64 target hosts (uname -m -> x86_64):
rm -rf ../certrobo-publish/linux-x64
dotnet publish CertRobo.csproj -c Release -r linux-x64 --self-contained false -o ../certrobo-publish/linux-x64
COPYFILE_DISABLE=1 tar --no-xattrs -czf ../certrobo-publish/certrobo-linux-x64.tar.gz -C ../certrobo-publish/linux-x64 .
scp ../certrobo-publish/certrobo-linux-x64.tar.gz <user>@<target-host>:/tmp/certrobo-linux.tar.gz

# For ARM64 target hosts (uname -m -> aarch64):
rm -rf ../certrobo-publish/linux-arm64
dotnet publish CertRobo.csproj -c Release -r linux-arm64 --self-contained false -o ../certrobo-publish/linux-arm64
COPYFILE_DISABLE=1 tar --no-xattrs -czf ../certrobo-publish/certrobo-linux-arm64.tar.gz -C ../certrobo-publish/linux-arm64 .
scp ../certrobo-publish/certrobo-linux-arm64.tar.gz <user>@<target-host>:/tmp/certrobo-linux.tar.gz
```

On the target Linux host, create a dedicated unprivileged `certrobo` service user and locked-down directories for binaries (`/opt/certrobo`), persistent state (`/var/lib/certrobo`), and configuration (`/etc/certrobo`):

```bash
sudo useradd --system --home-dir /var/lib/certrobo --create-home --shell /sbin/nologin certrobo
sudo mkdir -p /opt/certrobo /var/lib/certrobo/ca /var/lib/certrobo/dataprotection-keys /var/lib/certrobo/backups /etc/certrobo
```

Extract the prebuilt ZIP:

```bash
sudo unzip -q /tmp/certrobo-linux.zip -d /opt/certrobo
```

Or, for a source-built tarball, extract that instead:

```bash
sudo tar -xzf /tmp/certrobo-linux.tar.gz -C /opt/certrobo
```

Then set ownership and permissions:

```bash
sudo chown -R root:certrobo /opt/certrobo
sudo chmod -R u=rwX,g=rX,o= /opt/certrobo
sudo chmod 0750 /opt/certrobo/CertRobo
sudo chown -R certrobo:certrobo /opt/certrobo/static /var/lib/certrobo
sudo chmod 0700 /var/lib/certrobo /var/lib/certrobo/ca /var/lib/certrobo/dataprotection-keys /var/lib/certrobo/backups
sudo chown -R root:certrobo /etc/certrobo
sudo chmod 0750 /etc/certrobo
```

### 3. Configure Secret Custody and Environment

Generate a strong passphrase for encrypting CA private keys at rest (`AES-256-CBC`, PBKDF2-SHA256, 100,000 iterations) in a mode-`0600` file owned by `certrobo`:

```bash
sudo sh -c 'umask 077 && openssl rand -base64 32 > /etc/certrobo/ca.pass'
sudo chown certrobo:certrobo /etc/certrobo/ca.pass
sudo chmod 0600 /etc/certrobo/ca.pass
```

Create `/etc/certrobo/certrobo.env` and set ownership to `root:certrobo` with mode `0640`:

```bash
sudo tee /etc/certrobo/certrobo.env >/dev/null <<'EOF'
ASPNETCORE_ENVIRONMENT=Production
ASPNETCORE_URLS=http://127.0.0.1:5000
CertRobo__DataDirectory=/var/lib/certrobo
CertRobo__CaStorageDirectory=/var/lib/certrobo/ca
CertRobo__CaPassphraseFile=/etc/certrobo/ca.pass
CertRobo__PublicBaseUrl=http://pki.contoso.com
CertRobo__CrlValidityHours=168
EOF
sudo chown root:certrobo /etc/certrobo/certrobo.env
sudo chmod 0640 /etc/certrobo/certrobo.env
```

> **Custody Model:** CertRobo enforces a single shared at-rest CA storage passphrase across the active issuer, any maintained historical issuers (whose CRLs must continue to be refreshed until expiry), and any pending external-CA request.
> * When persistent custody is configured (`CertRobo__CaPassphraseFile`, `CERTROBO_CA_PASSPHRASE`, or `CertRobo__CaPassphrase`), initial CA creation, import, replacement, and runtime unlock must match the configured secret.
> * When no persistent passphrase is configured (manual-unlock mode), the CA starts **Locked** after every service restart until an administrator unlocks it in `/admin`.
> * When importing an existing CA from an encrypted PEM key or PKCS#12 (`.pfx`/`.p12`) bundle, the bundle's import decryption password may differ from CertRobo's at-rest CA storage passphrase.

### 4. Configure Platform MAC (SELinux / AppArmor) and `systemd` Service

**Rocky Linux 10 / RHEL 10 only (SELinux `Enforcing`):**
Label `/opt/certrobo/CertRobo` as `bin_t` so `systemd` can execute it, and enable `httpd_can_network_connect` so Nginx can proxy to Kestrel on `127.0.0.1:5000`:

```bash
sudo semanage fcontext -a -t bin_t '/opt/certrobo/CertRobo'
sudo restorecon -Rv /opt/certrobo /var/lib/certrobo /etc/certrobo
sudo setsebool -P httpd_can_network_connect 1
```

*(On Ubuntu 26.04 LTS, AppArmor is used instead of SELinux; skip the `semanage`, `restorecon`, and `setsebool` commands above.)*

Create `/etc/systemd/system/certrobo.service` (valid on both Rocky Linux 10 and Ubuntu 26.04 LTS; `UMask=0077` ensures any newly created SQLite database, WAL/SHM, and key files are created with private `0600` permissions):

```ini
[Unit]
Description=CertRobo Standalone Certificate Authority and Issuance Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=certrobo
Group=certrobo
WorkingDirectory=/opt/certrobo
EnvironmentFile=/etc/certrobo/certrobo.env
UMask=0077
ExecStart=/opt/certrobo/CertRobo
Restart=on-failure
RestartSec=5
KillSignal=SIGINT
SyslogIdentifier=certrobo

# Sandboxing
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/certrobo /opt/certrobo/static

[Install]
WantedBy=multi-user.target
```

Enable and start the service:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now certrobo.service
```

### 5. Configure the HTTPS Frontend and Host Firewall

The worked example uses **Nginx on the same host as CertRobo**, terminating TLS on TCP 443 and forwarding to Kestrel at `http://127.0.0.1:5000`. Keep the loopback-only `ASPNETCORE_URLS` setting from step 3; port 5000 does not need an inbound firewall rule. Replace **every** `pki.contoso.com` below with the DNS name clients will use, and point that name at the frontend before browsing to it.

Interactive HTTP requests redirect to HTTPS. Keep the public certificate and CRL download URLs reachable over plain HTTP on TCP 80 when they are used as AIA/CDP URLs: relying parties may need those downloads before they can validate a TLS connection. The Nginx example deliberately exempts those paths from the redirect. Set `CertRobo__PublicBaseUrl` to the stable HTTP publication address, as in step 3; that is separate from the HTTPS portal address. Issued certificates retain their embedded publication URLs.

#### Create a Temporary Self-Signed Frontend Certificate

This certificate protects the **web frontend**, and is separate from CertRobo's CA signing identity. It lets the browser-based setup work before the CA exists. If you already have a suitable server certificate, install its leaf/intermediate chain and matching private key at the paths below instead and skip generation.

On a fresh installation, generate a 30-day certificate with a DNS Subject Alternative Name. Use RSA 4096 so the key can later be reused for a CSR accepted by CertRobo's issuance profiles (RSA 2048 or 4096):

```bash
sudo install -d -o root -g root -m 0755 /etc/pki/nginx
sudo install -d -o root -g root -m 0700 /etc/pki/nginx/private
sudo sh -c '
  set -eu
  test ! -e /etc/pki/nginx/private/server.key
  test ! -e /etc/pki/nginx/server.crt
  umask 077
  openssl req -x509 -newkey rsa:4096 -sha256 -nodes -days 30 \
    -keyout /etc/pki/nginx/private/server.key \
    -out /etc/pki/nginx/server.crt \
    -subj "/CN=pki.contoso.com" \
    -addext "subjectAltName=DNS:pki.contoso.com" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
    -addext "extendedKeyUsage=serverAuth"
'
sudo chmod 0644 /etc/pki/nginx/server.crt
sudo openssl x509 -in /etc/pki/nginx/server.crt -noout -sha256 -fingerprint -dates
```

The browser will initially report an untrusted certificate. Compare its SHA-256 fingerprint with the value read directly on the server before accepting an exception for initial setup. Replace the temporary certificate with one trusted by your clients after CA setup (step 7), or use an existing trusted CA. A self-signed certificate encrypts the connection but does not establish server identity unless you verify or explicitly trust it. If a browser's existing HSTS policy prevents an exception, install the verified certificate in the client's trust store for bootstrap or use a certificate already trusted by that client.

#### Configure Nginx

Nginx allows only one `default_server` listener per IP/port pair. Resolve conflicts with the stock site before adding the configuration below:

* **On Rocky Linux 10 / RHEL 10:** `/etc/nginx/nginx.conf` ships with a built-in `server { listen 80; listen [::]:80; ... }` block inside `http {}`. On a dedicated CertRobo host, comment out or remove that complete default `server` block, preserving the surrounding `http` block and its includes, so `/etc/nginx/conf.d/certrobo.conf` can bind `listen 80 default_server;`.
* **On Ubuntu 26.04 LTS:** `/etc/nginx/nginx.conf` includes both `/etc/nginx/conf.d/*.conf` and `/etc/nginx/sites-enabled/*`. On a dedicated CertRobo host, remove the stock `/etc/nginx/sites-enabled/default` symlink (`sudo rm -f /etc/nginx/sites-enabled/default`)—or, if the host serves other virtual hosts, remove `default_server` from the competing site configuration—before testing Nginx.

Create `/etc/nginx/conf.d/certrobo.conf` (compatible with both Rocky Linux 10 and Ubuntu 26.04 LTS OpenSSL builds):

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name pki.contoso.com;

    # Keep public CA downloads reachable over HTTP for AIA/CDP clients.
    location ~ ^/(ca\.crt|ca\.p7b|issuer\.crt|rootca\.crt|ca\.crl|ca\.crl\.pem|authorities/[0-9]+/(ca\.(crt|p7b|crl|crl\.pem)|issuer\.crt))$ {
        proxy_pass http://127.0.0.1:5000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        # CertRobo currently applies HTTPS redirection globally. Report the
        # terminated scheme as HTTPS only for this public-download exception
        # so the backend does not redirect these HTTP AIA/CDP requests.
        proxy_set_header X-Forwarded-Proto https;
    }

    # Redirect interactive portal traffic to HTTPS
    location / {
        return 301 https://pki.contoso.com$request_uri;
    }
}

server {
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    http2 on;
    server_name pki.contoso.com;

    ssl_certificate     /etc/pki/nginx/server.crt;
    ssl_certificate_key /etc/pki/nginx/private/server.key;
    ssl_session_cache   shared:SSL:10m;
    ssl_session_timeout 10m;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ciphers         ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
    ssl_prefer_server_ciphers off;

    location / {
        proxy_pass http://127.0.0.1:5000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        proxy_buffering off;
    }
}
```

Test and start/reload Nginx:

```bash
# Rocky Linux 10 / RHEL 10 only (relabel TLS certificate files for SELinux):
sudo restorecon -Rv /etc/pki/nginx /etc/nginx

# Both Rocky Linux 10 and Ubuntu 26.04 LTS:
sudo nginx -t
sudo systemctl enable --now nginx.service
sudo systemctl reload nginx.service
```

#### Open HTTP and HTTPS in firewalld, If Active

Check whether firewalld is installed and running:

```bash
command -v firewall-cmd
sudo firewall-cmd --state
sudo firewall-cmd --get-active-zones
```

If the command is absent or the daemon is inactive, skip these firewalld commands and configure the firewall that actually manages the host (for example, UFW on Ubuntu). Do not enable a different firewall as part of this procedure. Also allow TCP 80/443 through any upstream firewall or security group that separates clients from the frontend.

Choose the zone that applies to the client-facing interface or source network; `public` below is an example, not a required zone. Add only the HTTP and HTTPS services, both at runtime and permanently, without reloading unrelated rules:

```bash
CERTROBO_FIREWALL_ZONE=public  # Replace with the applicable zone from above.
sudo firewall-cmd --zone="$CERTROBO_FIREWALL_ZONE" --add-service=http
sudo firewall-cmd --zone="$CERTROBO_FIREWALL_ZONE" --add-service=https
sudo firewall-cmd --permanent --zone="$CERTROBO_FIREWALL_ZONE" --add-service=http
sudo firewall-cmd --permanent --zone="$CERTROBO_FIREWALL_ZONE" --add-service=https
sudo firewall-cmd --zone="$CERTROBO_FIREWALL_ZONE" --list-services
sudo firewall-cmd --permanent --zone="$CERTROBO_FIREWALL_ZONE" --list-services
```

#### Verify the Frontend Before Browser Setup

From another client, confirm that HTTP redirects to the canonical HTTPS hostname, the HTTPS certificate is the expected one, and `/setup` loads. Once a CA exists, also confirm that its public issuer/CRL URLs respond over HTTP **without** a redirect. A not-yet-initialised CA may return an error for those downloads until setup is complete.

```bash
curl -I http://pki.contoso.com/
# Copy only the public server.crt to the client first for this bootstrap check.
curl --cacert ./server.crt -o /dev/null -w '%{http_code}\n' https://pki.contoso.com/setup
# After CA setup (use the actual URLs embedded in issued certificates):
curl -I http://pki.contoso.com/issuer.crt
curl -I http://pki.contoso.com/ca.crl
```

If HTTPS returns 502, check `systemctl status certrobo nginx`, `journalctl -u certrobo`, and Nginx's error log; on SELinux hosts also check the `httpd_can_network_connect` boolean from step 4 and the certificate labels. If the portal loads but repeatedly disconnects, check the WebSocket upgrade headers and proxy timeouts in the HTTPS server block. Do not open port 5000 to work around a proxy error.

#### Other Frontends

HAProxy can provide the same arrangement: TLS termination, a portal redirect with HTTP exceptions for public CA downloads, WebSocket support, and correct forwarded scheme/client-address headers. Adapt its configuration to your environment rather than combining it with the Nginx example.

Kestrel can also serve HTTPS directly using an explicitly configured server certificate. That is an alternative deployment layout, not a reverse proxy: it requires certificate/private-key access for the application account, listener/privileged-port configuration, and deliberate handling of HTTP CA downloads alongside portal redirects. Simply changing `ASPNETCORE_URLS` to an HTTPS URL does not provision a certificate. The Nginx procedure above keeps those frontend concerns separate from the unprivileged application service.

References: [firewalld runtime/permanent configuration](https://firewalld.org/documentation/configuration/runtime-versus-permanent.html), [firewall-cmd options](https://firewalld.org/documentation/man-pages/firewall-cmd.html), [Nginx WebSocket proxying](https://nginx.org/en/docs/http/websocket.html), and [ASP.NET Core proxy configuration](https://learn.microsoft.com/en-us/aspnet/core/host-and-deploy/proxy-load-balancer?view=aspnetcore-10.0).

### 6. Bootstrap Initial Administrator and CA Hierarchy

With the HTTPS frontend running, open `https://pki.contoso.com/setup`, create the initial administrator, then use `/admin` to configure the CA hierarchy. Use your own hostname throughout this guide.

Alternatively, complete setup headlessly via the CLI as the `certrobo` user:

```bash
# 1. Optional: inspect legacy settings.xml and import <Defaults> without guessing AD accounts
sudo -u certrobo sh -c 'set -a && . /etc/certrobo/certrobo.env && set +a && cd /opt/certrobo && ./CertRobo --inspect-legacy-settings static/settings.xml.example --import-defaults'

# 2. Bootstrap the initial Administrator account (locks /setup afterwards)
sudo -u certrobo sh -c 'set -a && . /etc/certrobo/certrobo.env && set +a && cd /opt/certrobo && ./CertRobo --bootstrap-admin admin "<StrongAdminPassword>" "*"'

# 3. Initialise a Root CA and Subordinate Issuing Intermediate CA
sudo -u certrobo sh -c 'set -a && . /etc/certrobo/certrobo.env && set +a && cd /opt/certrobo && ./CertRobo --init-ca "Contoso Root CA" "root-ca.contoso.com" RSA-4096 3650 "http://pki.contoso.com/ca.crl" "http://pki.contoso.com/ca.crt"'
sudo -u certrobo sh -c 'set -a && . /etc/certrobo/certrobo.env && set +a && cd /opt/certrobo && ./CertRobo --init-ca "Contoso Issuing Intermediate CA" "issuing-ca.contoso.com" ECDSA-384 1825 "http://pki.contoso.com/ca.crl" "http://pki.contoso.com/ca.crt" --subordinate'
```

### 6A. Externally Signed Issuing CA

CertRobo can generate and retain an encrypted Issuing CA key locally while an external parent CA signs its PKCS #10 request. This supports initial setup and replacement; during replacement, the current CA continues issuing until the validated replacement is explicitly activated.

In **Administration → Certificate authority**, choose:

1. **Generate Self-Signed Root CA** for a standalone trust hierarchy.
2. **Import Existing Issuing CA** when certificate and private key material already exist.
3. **Request Issuing CA from External CA** to generate the key and CSR inside CertRobo.

For the third path:

1. Choose the RSA/ECDSA key parameters and create the pending request.
2. Download the existing `.csr`. Repeated downloads, page refreshes, and restarts return the same CSR and do not regenerate its key.
3. Have the parent CA issue a subordinate CA certificate. Supply the signed certificate and complete parent/root chain as PEM, DER, or certificate-only PKCS #7/P7B.
4. Review the validated subject, issuer, SHA-256 fingerprint, validity, authoritative KeyUsage/path-length, name/EKU constraints, and ordered chain.
5. Explicitly activate it. A failed upload or cancellation does not replace the active CA.

The equivalent headless flow is:

```bash
sudo -u certrobo sh -c 'set -a && . /etc/certrobo/certrobo.env && set +a && cd /opt/certrobo && ./CertRobo --request-external-ca "Contoso Issuing CA" "issuing-ca.contoso.com" ECDSA-384 /tmp/issuing-ca.csr'

# After the parent returns the signed certificate and chain:
sudo -u certrobo sh -c 'set -a && . /etc/certrobo/certrobo.env && set +a && cd /opt/certrobo && ./CertRobo --complete-external-ca /tmp/issuing-ca.crt /tmp/parent-chain.p7b'
```

#### Parent CA Requirements

The parent must return a currently valid subordinate CA certificate whose public key matches the CSR, with:

* critical `BasicConstraints: CA=true`;
* `KeyUsage` containing both `keyCertSign` and `cRLSign`;
* a complete, cryptographically valid path to an explicitly supplied self-signed trust anchor;
* sufficient `pathLenConstraint` to permit this Issuing CA; and
* no critical restrictions CertRobo cannot safely enforce.

Returned permissions are authoritative. CertRobo enforces supported DNS NameConstraints and EKU restrictions on subsequent leaf issuance and rejects unsupported NameConstraints forms or critical extensions. Leaf validity is bounded by the earliest expiry and latest start date across the complete usable issuing chain, including the trust anchor. Operational policy is therefore that an expired trust anchor stops new issuance even if the Issuing CA certificate itself remains valid.

#### Optional Microsoft AD CS CES Connector

The pending-request view can optionally submit the same local CSR to Microsoft **Certificate Enrollment Web Service (CES)** using HTTPS and [MS-WSTEP]. It does not use LDAP, domain membership, GPO, `/certsrv` page scraping, or Windows-only enrolment APIs.

Configure the direct `service.svc/CES` HTTPS endpoint, certificate template name, bounded timeout, and one authentication mode:

* **Username/password**: sent as a WS-Security UsernameToken (`PasswordText`) inside the SOAP 1.2 request, not HTTP Basic authentication. The account needs only the CA/template enrolment permissions required by your policy.
* **TLS client certificate**: optional; configure a matching certificate/private key accepted by the CES endpoint.

Connector passwords/client private keys are encrypted with the persisted ASP.NET Core Data Protection key ring. `CERTROBO_ADCS_CES_PASSWORD` may supply a runtime-only username/password secret instead. For an internally issued CES HTTPS certificate, configure the internal self-signed Root CA and any required intermediates as **Custom Server TLS Trust**. Hostname and chain validation remain mandatory; there is no skip-validation option and redirects are refused.

The AD CS certificate template should:

* be published on the target Enterprise CA and permit the connector account to enrol;
* use **Supply in the request** for the subject when the submitted PKCS #10 subject is authoritative;
* issue a subordinate CA certificate with `BasicConstraints CA=true`, `keyCertSign`, and `cRLSign`;
* set a path-length compatible with CertRobo's requested role; and
* either issue immediately or use normal CA manager approval.

CES outcomes are persisted as issued, pending approval, denied, authentication failure, transport failure, or submission outcome uncertain. Pending requests can be retrieved with WSTEP `QueryTokenStatus` when CES supplies/accepts the AD CS Request ID. After a timeout or connection loss following transmission, CertRobo does not automatically resubmit because the CA might already have accepted the request; reconcile by Request ID or use manual completion.

Manual completion remains available whenever CES is disabled, unavailable, denied, or cannot retrieve a pending request.

### 7. Replace the Temporary Frontend Certificate

Once CertRobo has a working issuing CA, use it to issue a TLS certificate for the frontend, or obtain one from another CA trusted by the clients. For an external CA, install the returned leaf/intermediate chain at `/etc/pki/nginx/server.crt` with its matching key at `/etc/pki/nginx/private/server.key`, then validate and reload Nginx as below. Do not replace the application CA signing key or import the temporary frontend certificate as a CA.

Issue the Nginx TLS server certificate and TLS server chain (`--issue-csr <user> <csrPath> <outCertPath> [<outTlsServerChainPath>]` writes the leaf plus intermediate CA(s) without the self-signed Root CA to `<outTlsServerChainPath>`; pass `--root-out <path>` or `--fullchain-out <path>` if you also want the Root CA or complete chain written out, or use `--export-issued <serialHex> <outCertPath> [<outTlsServerChainPath>]` to recover outputs for an already-issued certificate):

```bash
sudo mkdir -p /etc/pki/nginx/private
sudo chmod 0700 /etc/pki/nginx/private

# Reuse the frontend key created in step 5; do not overwrite it.
sudo openssl req -new -key /etc/pki/nginx/private/server.key \
  -subj '/C=US/ST=Washington/L=Redmond/O=Contoso Corporation/OU=IT/CN=pki.contoso.com' \
  -addext 'subjectAltName=DNS:pki.contoso.com' \
  -out /tmp/host-tls.csr
sudo chmod 0644 /tmp/host-tls.csr

sudo -u certrobo sh -c 'set -a && . /etc/certrobo/certrobo.env && set +a && cd /opt/certrobo && ./CertRobo --issue-csr admin /tmp/host-tls.csr /tmp/host-leaf.crt /tmp/host-tlschain.crt --root-out /tmp/host-rootca.crt'
sudo install -o root -g root -m 0644 /tmp/host-tlschain.crt /etc/pki/nginx/server.crt.new
sudo mv /etc/pki/nginx/server.crt.new /etc/pki/nginx/server.crt
# Rocky Linux / RHEL only:
# sudo restorecon -Rv /etc/pki/nginx
sudo nginx -t && sudo systemctl reload nginx.service
sudo rm -f /tmp/host-tls.csr /tmp/host-leaf.crt /tmp/host-tlschain.crt
```

Optional: add the Root CA trust anchor to the local host trust store:

```bash
# Rocky Linux 10 / RHEL 10:
sudo cp /tmp/host-rootca.crt /etc/pki/ca-trust/source/anchors/certrobo-rootca.crt
sudo update-ca-trust
sudo rm -f /tmp/host-rootca.crt

# Ubuntu 26.04 LTS:
sudo cp /tmp/host-rootca.crt /usr/local/share/ca-certificates/certrobo-rootca.crt
sudo update-ca-certificates
sudo rm -f /tmp/host-rootca.crt
```


Installing a root on the server does not distribute trust to browsers or other clients. Distribute the CA trust anchor through your normal client-management process, remove any temporary trust installed for bootstrap, and arrange renewal before the frontend certificate expires. Replacing or renewing this Nginx certificate requires a validated Nginx reload, not a CertRobo service restart.

---

## Reference: Profiles, Policy, Recovery, and Cutover

1. **Supported TLS Server Leaf Profiles**
   * `tls-server-ecdsa-256` (ECDSA P-256, `digitalSignature`, `serverAuth` + `clientAuth`)
   * `tls-server-ecdsa-384` (ECDSA P-384, `digitalSignature`, `serverAuth` + `clientAuth`)
   * `tls-server-rsa-2048` (RSA 2048, `digitalSignature` + `keyEncipherment`, `serverAuth` + `clientAuth`)
   * `tls-server-rsa-4096` (RSA 4096, `digitalSignature` + `keyEncipherment`, `serverAuth` + `clientAuth`)

2. **DNS and IP Identity Policy Rules**
   * Wildcard pattern `*.contoso.com` authorises any subdomain of `contoso.com` (including wildcard certificates like `*.contoso.com`) as well as the apex domain `contoso.com`.
   * A bare domain like `contoso.com` matches only that exact apex domain.
   * A single `*` allows all valid multi-label DNS domains. DNS rules never authorise IP addresses.
   * In **Administration → Local accounts**, select a user and add an identity permission with type **IP address / CIDR**. Grant it to that user or explicitly to all members of one of their roles, and select the permitted certificate profile. Inherited role permissions are displayed separately; removing one affects every member of that role.
   * IP permissions accept an exact IPv4/IPv6 address (stored as `/32` or `/128`) or a CIDR network, for example `192.0.2.0/24` or `2001:db8::/48`. A CIDR must name the network itself: `192.0.2.7/24` is rejected rather than silently widened to `192.0.2.0/24`. Universal IP grants are explicit and separate: `0.0.0.0/0` for IPv4 and `::/0` for IPv6. A network grant permits certificates for individual addresses in that network; it never places a CIDR range in a leaf SAN.
   * Every requested DNS and IP identity must match a user or role grant for the selected profile. A mixed request is rejected in full if any identity lacks permission. This includes link-local addresses that appliances may add automatically; private, link-local and loopback addresses receive no implicit exceptions.
   * IP matching uses address bytes and prefix bits, with no DNS resolution or IPv4/IPv6 cross-family matching. IPv6 text is canonicalised for display and records. IPv4 must use four decimal components without leading zeroes. Scoped IPv6 addresses (`%interface`), bracketed/port-qualified addresses, IPv4-mapped IPv6 and legacy abbreviated/octal/hexadecimal IPv4 forms are rejected. Request a mapped address as an ordinary IPv4 literal instead.
   * The CSR generator accepts DNS names and IP literals in its SAN list. Imported appliance CSRs may have a descriptive Common Name, such as `Web server-device`, when valid SAN identities are present. DNS/IP Common Names still require permission and are included in the issued SANs; a descriptive label alone is insufficient. CSR signatures are always verified against the original signed request.
   * The certificate ledger and retry recovery include both DNS and IP identities. Existing databases are upgraded automatically on startup; existing permission rows, including `*`, remain DNS-only. Back up application state before upgrading. An older binary cannot enforce IP grants, so do not roll back while relying on them.
   * Issuing-chain restrictions remain enforced. DNS NameConstraints continue to apply to DNS identities; IP NameConstraints on an imported CA chain remain unsupported and cause chain rejection rather than being ignored.

3. **Password Recovery & Break-Glass Reset**
   * Administrators can enable/disable accounts and reset passwords from `/admin`. Disabling an account or resetting its password immediately rotates its `SecurityStamp` and invalidates active sessions.
   * If all administrators are locked out, run from the host CLI:
     ```bash
     sudo -u certrobo sh -c 'set -a && . /etc/certrobo/certrobo.env && set +a && cd /opt/certrobo && ./CertRobo --reset-admin-password <username> "<newPassword>"'
     ```

4. **Consistent Backup, Restore, and Cutover Notes**
   * `BackupRestoreService` creates a consistent online snapshot (`VACUUM INTO`) of `certrobo.db` together with `ca/*.p8.enc` and `dataprotection-keys/*.xml`. This includes pending external-enrolment records, pending encrypted keys, non-secret WSTEP continuation data, encrypted connector credentials, and the Data Protection keys needed to recover those credentials. The state backup ZIP itself is **not** encrypted as a whole and contains sensitive application state (the Identity database, Data Protection keys, and encrypted CA keys): protect the archive at rest and in transit. The archive does **not** contain `/etc/certrobo/ca.pass` or `certrobo.env`: back up the CA passphrase securely and separately, along with the configuration needed to restore it. The original passphrase is required to unlock its encrypted signing keys. You can download a backup archive from `/admin` or run from the CLI:
     ```bash
     sudo -u certrobo sh -c 'set -a && . /etc/certrobo/certrobo.env && set +a && cd /opt/certrobo && ./CertRobo --backup /var/lib/certrobo/backups/certrobo-backup.zip'
     ```
   * **Optional Root CA PKCS#12 in Administrator State Backup (`/admin` UI):** In **Administration → Settings and maintenance → Consistent State Backup**, an authenticated Administrator can explicitly opt in to including a portable PKCS#12 bundle (`ca-pkcs12/root-ca-<id>-<name>.p12`) for a selected locally managed Root CA inside the state backup ZIP. When enabled, CertRobo requires CA key custody to be unlocked, encrypts the PKCS#12 private key and certificate bags using `PBES2-PBKDF2-HMAC-SHA256` with `AES-256-CBC` and a PKCS#12 `HMAC-SHA256` integrity MAC (100,000 iterations), and protects it with a freshly generated 7-word passphrase sampled independently and uniformly with replacement from the EFF long wordlist (`Resources/Passphrases/eff_large_wordlist.txt`, CC BY 4.0 Electronic Frontier Foundation) separated by `-`. The generated passphrase is displayed once in the UI for separate storage and is never logged, persisted, or written inside the ZIP. It protects only the extra `.p12` artefact and does **not** replace the CA storage passphrase required to unlock or restore `ca/*.p8.enc`. The CLI `--backup` command always produces an ordinary state backup without the optional PKCS#12 artefact.
   * Before restoring, stop CertRobo and any other processes that access its data. Restore the corresponding passphrase and configuration securely, then restore the archive and restart the service. Test recovery on a separate system before relying on the backup.
     ```bash
     sudo systemctl stop certrobo.service
     sudo -u certrobo sh -c 'set -a && . /etc/certrobo/certrobo.env && set +a && cd /opt/certrobo && ./CertRobo --restore /var/lib/certrobo/backups/certrobo-backup.zip'
     sudo systemctl start certrobo.service
     ```
   * Note that rolling back to an earlier backup after certificates have been delivered to clients cannot undo trust in already-issued certificates; if importing an existing CA identity from AD CS, fence the old signer first, set the initial serial and CRL number floors above the highest previously issued values, and seed any unexpired revoked serials in `/admin`.
   * **CA Key Custody Verification & Mixed-Passphrase Recovery:**
     If a deployment previously encrypted a historical or replacement CA key with a different passphrase (or rotated `/etc/certrobo/ca.pass`), stop the running service, take an offline backup, and converge all stored keys to the configured shared custody secret without overwriting original `.p8.enc` key files. Keep a separate, secure offline copy of all legacy and current passphrases before starting; never use the sole copy of a passphrase as a staging file on the host:
     ```bash
     # 1. Stop the running service and take a consistent offline backup before modifying key custody
     if ! sudo systemctl stop certrobo.service; then
         echo "ERROR: Failed to stop certrobo.service; aborting CA key custody migration." >&2
         false
     elif ! sudo -u certrobo sh -c 'set -e; set -a && . /etc/certrobo/certrobo.env && set +a && cd /opt/certrobo && ./CertRobo --backup /var/lib/certrobo/backups/pre-reprotect-backup.zip'; then
         echo "ERROR: Pre-migration backup failed; aborting CA key custody migration." >&2
         false
     else
         # 2. Inspect current custody status (a non-zero exit is expected before mixed-passphrase keys are re-protected)
         if ! sudo -u certrobo sh -c 'set -e; set -a && . /etc/certrobo/certrobo.env && set +a && cd /opt/certrobo && ./CertRobo --verify-ca-custody'; then
             echo "Pre-migration custody mismatch confirmed; proceeding with key re-protection." >&2
         fi

         # 3. Re-protect incompatible keys, verify post-migration custody health, and start the service only if both succeed
         if sudo -u certrobo sh -c 'set -e; set -a && . /etc/certrobo/certrobo.env && set +a && cd /opt/certrobo && ./CertRobo --reprotect-ca-keys /etc/certrobo/legacy-ca.pass' \
             && sudo -u certrobo sh -c 'set -e; set -a && . /etc/certrobo/certrobo.env && set +a && cd /opt/certrobo && ./CertRobo --verify-ca-custody'; then
             sudo systemctl start certrobo.service
         else
             echo "ERROR: CA key custody migration or post-migration verification failed; keeping certrobo.service stopped." >&2
             false
         fi
     fi
     ```
     Do **not** delete `/etc/certrobo/legacy-ca.pass` or retire your independent offline copy of the legacy passphrase(s) until `--reprotect-ca-keys` and `--verify-ca-custody` have both exited `0`, `certrobo.service` has started cleanly, and active issuance and CRL refresh have been verified. Note that file deletion utilities (such as `rm` or `shred`) do not guarantee physical erasure on SSDs, copy-on-write filesystems, or journalled/networked storage.

5. **Issuer-Specific Publication and Export Behaviour**
   * Set `CertRobo__PublicBaseUrl` to the externally reachable plain-HTTP PKI origin. New authorities using default publication paths then receive stable issuer URLs such as `http://pki.contoso.com/authorities/3/issuer.crt` (DER AIA certificate) and `http://pki.contoso.com/authorities/3/ca.crl`. `/ca.crt`, `/ca.p7b`, `/issuer.crt`, `/ca.crl`, and `/ca.crl.pem` remain compatibility aliases for the active issuer; `/rootca.crt` returns only the trust anchor.
   * Historical issuer chains and CRLs remain available by authority ID after rollover. Each issued record retains its actual `CaAuthorityId` and chain, so later downloads do not silently switch to the current issuer.
   * Export ZIPs include leaf PEM, leaf-only PKCS #12 and PKCS #7, full-chain PKCS #12/P7B, a TLS server-chain PEM containing the leaf plus intermediate CA(s), and a separate `rootca.crt` trust anchor. A self-signed root is not inserted into the TLS server-chain file. Leaf `.p12` and `-chained.p12` files inside the export ZIP remain passwordless for convenience and include an empty-password PKCS #12 integrity MAC (`HMAC-SHA1` with `PBES2-PBKDF2-HMAC-SHA256` `AES-256-CBC` bags) to detect accidental container corruption (verified with .NET `X509CertificateLoader` and OpenSSL `3.x`; this MAC does not encrypt or provide confidentiality for the private key because the empty password is public).
   * Certificates issued before issuer-specific URLs were introduced may contain the legacy `/ca.crt` or `/ca.crl` active aliases. Their original issuer records and signed CRLs are preserved, but those already-encoded URLs cannot be changed retrospectively. Pin legacy relying parties to the corresponding `/authorities/{id}/...` resource during rollover.
   * CertRobo publishes CRLs only for certificates it issues under each stored CA identity. It does not mirror a parent CA's CRL/OCSP service and never copies the parent's revocation URL onto leaf certificates.

6. **Disposable AD CS CES Integration Test Procedure**
   * This repository's automated tests validate WSTEP envelopes/parsing and issued, pending, denied, authentication, TLS, transport, ambiguous-submission, restart, retrieval, and manual-fallback states using disposable HTTPS handlers. They do not prove interoperability with a real CES deployment.
   * On an explicitly authorised disposable Windows Server Enterprise CA:
     1. Publish a subordinate-CA template as described above and grant a non-privileged test account Enrol permission.
     2. Install/configure CES with Username/Password authentication and a valid HTTPS Server Authentication certificate.
     3. Trust the HTTPS issuing chain in CertRobo via **Custom Server TLS Trust** if it is private.
     4. Generate a pending Issuing CA request in CertRobo, configure the exact `https://.../service.svc/CES` URL and template name, and submit.
     5. For immediate issuance, expect **Ready for Activation** and verify the displayed fingerprint against `certutil -dump`.
     6. Enable CA manager approval, submit a fresh request, expect **Awaiting Parent CA Approval** with a persisted Request ID, approve it in the CA console, then use **Check Pending Status** and expect **Ready for Activation**.
     7. Deny a fresh request and expect a distinct denied state; use a wrong password and expect authentication failure; present an untrusted or name-mismatched HTTPS certificate and expect TLS/trust failure.
     8. Interrupt the connection after submission and confirm **Submission Outcome Uncertain** blocks ordinary resubmission. Reconcile using the CA Request ID or manual certificate upload.
     9. Before activation, confirm the existing issuer still signs. After explicit activation, issue a test leaf and verify with:
        ```bash
        openssl verify -CAfile parent-root.pem -untrusted certrobo-issuing-ca.pem issued-leaf.crt
        openssl verify -crl_check -CAfile parent-root.pem -untrusted certrobo-issuing-ca.pem -CRLfile certrobo.crl.pem issued-leaf.crt
        ```

## Licence

CertRobo is Copyright © 2022-2026 Alice Kallista Saunier. All rights
reserved. The author gratefully acknowledges the support of Xactly
Corporation in producing and releasing this software.

CertRobo is developed collaboratively by Alice and Veyra, her
synthetic engineering collaborator. Veyra has contributed
substantially to its architecture, implementation, testing, security
review, and documentation. This work reflects their shared engineering
judgement and iterative review.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.
