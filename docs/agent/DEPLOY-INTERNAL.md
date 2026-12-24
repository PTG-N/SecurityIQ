# SecurityIQ agent: internal deployment kit (Quest Global)

**For:** Quest Global infrastructure, endpoint and security teams.
**Scope:** Quest Global internal devices only. **Windows and Linux.**
macOS is on hold.
**No purchased certificates:** Windows binaries are signed with a
code-signing certificate from the internal AD CS; Linux packages and
repositories are signed with a team GPG key.

Work top to bottom. Every box is one action with one owner. Replace
`securityiq.corp.example` with the real server hostname everywhere.

General reference: `packaging/README.md` (all OSes, troubleshooting) and
`scripts/deploy/README.md` (Intune and GPO wrappers).

---

## 0. Owners and inputs

| Item | Owner | Where it goes |
| --- | --- | --- |
| Server hostname + TLS certificate | Infra (server) | the SecurityIQ server |
| `ca.pem` (CA that issued the server certificate) | PKI | every device |
| Code-signing certificate (AD CS) | PKI + release engineer | GitHub secrets |
| Team GPG key | Release engineer (key custodian) | GitHub secrets; public key on every Linux device |
| Fleet enrolment tokens (one per wave) | SecurityIQ admin (console) | Intune / GPO / Ansible |
| Firewall and proxy rules | Network | perimeter, proxy, host firewalls |
| GPO / Intune profiles | Endpoint team | AD / Intune |
| CrowdStrike / Defender exclusions | Security operations | Falcon console / Defender policy |

---

## 1. Server hostname and TLS certificate

- [ ] Pick one stable DNS name, e.g. `securityiq.corp.example`. Devices
      store it at enrolment; changing it later means re-enrolling.
- [ ] Create internal DNS A/AAAA records. If laptops must report while
      off the corporate network, decide now how they reach the server
      (VPN always-on, or a published endpoint). The agent has **no**
      proxy support (section 3).
- [ ] Issue the server TLS certificate from the internal AD CS
      (Web Server template):
  - SAN: DNS name = the hostname above (the agent checks the SAN, not CN)
  - EKU: Server Authentication (1.3.6.1.5.5.7.3.1)
  - RSA 2048+ or P-256; validity 1 year or less
- [ ] Install it on the server **with the full chain** (leaf + issuing CA).
- [ ] Restrict who can enrol Web Server certificates for that hostname.
      The agent trusts any certificate from the CA in `ca.pem` that names
      the hostname, so anyone who can obtain one can impersonate the server.

Check from a device:

```
openssl s_client -connect securityiq.corp.example:443 -servername securityiq.corp.example -showcerts </dev/null
```

## 2. `ca.pem`: the CA pin

The agent trusts **only** `ca.pem` for its server, never the Windows or
Linux certificate store, and refuses to start without it (review SR-05).

- [ ] Export the CA that issued the server certificate (issuing CA, or the
      root if the server sends the full chain) as **Base-64 (PEM)**. The
      file starts with `-----BEGIN CERTIFICATE-----`. Name it `ca.pem`.
      It is public, not a secret.
- [ ] Put it in source control of the deployment tooling (not this repo),
      next to the MSI / Ansible role.
- [ ] Distribute it with the installer:

| Tool | How | Ends up at |
| --- | --- | --- |
| Intune Win32 | `ca.pem` next to the MSI before `package.ps1` (it refuses without) | `C:\ProgramData\SecurityIQ\ca.pem` |
| Intune LOB MSI | not possible: LOB apps take only the `.msi` (section 9) | — |
| GPO | `ca.pem` next to the MSI in SYSVOL | `C:\ProgramData\SecurityIQ\ca.pem` |
| apt / dnf | `SECURITYIQ_CA_FILE` in `/etc/securityiq/enrol.env`, or stage `/etc/securityiq/ca.pem` first | `/etc/securityiq/ca.pem` (root, 0644) |
| Ansible | `copy` to `/etc/securityiq/ca.pem` before the package | same |

- [ ] **CA renewal:** put the new CA in `ca.pem` on every device **before**
      the server certificate moves to it (replace the file, restart the
      service). A PEM file may hold both old and new CA during the change.

## 3. Network and proxy

The agent opens one kind of connection: **HTTPS (mutual TLS) to
`securityiq.corp.example:443`**. It ignores system and environment proxy
settings and connects directly.

- [ ] Allow TCP 443 from every device subnet (and VPN pools) **directly**
      to the server; no proxy hop.
- [ ] **No TLS interception** for the agent hostname, anywhere (Zscaler,
      Netskope, Palo Alto decryption, Blue Coat, CrowdStrike Firewall): add
      `securityiq.corp.example` to the SSL-inspection bypass list. Mutual
      TLS with a pinned CA cannot work through an interception proxy; the
      symptom is "certificate signed by unknown authority" in the agent log.
- [ ] If a PAC file or WPAD exists, add `securityiq.corp.example` to the
      DIRECT list, so other tools on the device agree.
- [ ] Host firewalls: allow outbound 443 for `securityiq-agent.exe` /
      `/usr/bin/securityiq-agent`. Nothing inbound is needed.
- [ ] Linux repositories (section 11): allow HTTPS from Linux hosts to the
      repository host (may go through the proxy: apt/dnf honour proxies,
      and signatures are checked end to end).
- [ ] Windows CI signing uses a public RFC 3161 timestamp server
      (default `http://timestamp.digicert.com`) from GitHub-hosted runners:
      nothing to open internally. On a self-hosted runner, allow it.

## 4. Code-signing certificate (AD CS)

Duplicate the built-in **Code Signing** template:

| Setting | Value |
| --- | --- |
| Template name | `QG-CodeSigning-SecurityIQ` |
| Compatibility | CA: Windows Server 2016+; recipient: Windows 10 / Server 2016+ |
| Validity / renewal | 1 year / 6 weeks (the CA's own validity must be longer) |
| Extended Key Usage | **Code Signing, 1.3.6.1.5.5.7.3.3 only** |
| Key usage | Digital signature, critical |
| Cryptography | Provider: Key Storage Provider; **RSA 3072** (preferred) or **ECDSA P-256**; hash SHA-256 |
| Request handling | **Do not allow the private key to be exported** |
| Subject name | Supply in the request; **O = the legal entity's registered name**, CN = the same; C, L, ST as registered |
| Issuance requirements | CA certificate manager approval |
| Security | Enrol: only the named release key custodians group |

Notes:

- [ ] **Subject = legal entity, and keep it stable.** WDAC and AppLocker
      publisher rules (section 7) match the subject, so a renewal with the
      same subject and issuing CA needs no rule change.
- [ ] Prefer **RSA 3072**. P-256 works for Authenticode on Windows 10+,
      but RSA avoids surprises with older tools.
- [ ] Publish the CA's CRL (CDP) and AIA over HTTP reachable from devices,
      including off-network laptops if they verify signatures there.

**Exportability and the CI secret.** The CI job (`.github/workflows/
agent-release.yml`) needs the key as a PFX in a GitHub secret, and a key
enrolled through this template cannot be exported. Two ways, pick one:

1. **CSR route (works with the template as above).** On a hardened admin
   workstation, the key custodian creates the key and a CSR outside Windows
   enrolment (`openssl req -new -newkey rsa:3072 -sha256 -nodes -keyout
   siq-sign.key -subj "/C=../O=<legal entity>/CN=<legal entity>" -out
   siq-sign.csr`), submits it (`certreq -submit -attrib
   "CertificateTemplate:QG-CodeSigning-SecurityIQ" siq-sign.csr`), builds
   the PFX with the chain (`openssl pkcs12 -export -inkey siq-sign.key -in
   siq-sign.cer -certfile chain.pem -out siq-sign.pfx`), puts it in the
   GitHub secrets, and then **securely deletes** the key, CSR and PFX from
   the workstation. The template flag governs Windows-generated keys only;
   record this exception in the PKI register.
2. **Key Vault route (stronger, not yet approved):** see "Option: key in
   Azure Key Vault" below. The key never leaves the HSM.

**GitHub configuration** (repository → Settings → Secrets and variables →
Actions, preferably in an Environment `release` with required reviewers):

| Name | Kind | Value |
| --- | --- | --- |
| `WINDOWS_SIGNING_CERT` | secret | `[Convert]::ToBase64String([IO.File]::ReadAllBytes('siq-sign.pfx'))` |
| `WINDOWS_SIGNING_CERT_PASSWORD` | secret | the PFX password (long, random) |
| `WINDOWS_SIGNING_CA_CHAIN` | variable | optional: PEM of issuing + root CA, if the PFX lacks the chain |
| `WINDOWS_SIGNING_THUMBPRINT` | variable | optional pin of the leaf certificate; a comma-separated list is allowed (old and renewed during a renewal) |
| `WINDOWS_TIMESTAMP_URL` | variable | optional; default `http://timestamp.digicert.com` |
| `AGENT_REQUIRE_SIGNING` | variable | `true` once the secrets exist: unsigned release runs then fail |

What CI does: imports the PFX into the runner's `CurrentUser\My` store
(key not exportable), the chain into the runner's machine stores, signs
`securityiq-agent.exe`, `install-agent.ps1` and `apply-update.ps1`, builds
the MSIs, signs them (`signtool sign /fd SHA256 /tr <TSA> /td SHA256`),
checks each with `signtool verify /pa /v` plus signer and timestamp, and
removes certificate, key and chain in an always-run step. Without the
secrets the job skips signing with a notice. Script:
`scripts/sign/windows-sign.ps1`.

**Renewal (every year): runbook.** Self-update keeps working across a
renewal. The updater (`packaging/windows/apply-update.ps1`, run by the
`\SecurityIQ\Agent Update` task) accepts a staged binary when Windows
reports its Authenticode signature `Valid` and it comes from the same
publisher: the installed binary's certificate, **or** a renewed certificate
with the **same subject**, the Code Signing EKU, issued by the **same
issuing CA** as the installed binary's certificate. It no longer pins the
leaf thumbprint. (The agent's own `apply-update` still checks the Ed25519
command-key signature; nothing in the Go updater pins a certificate.)

1. [ ] Six weeks before expiry (CI warns 30 days before): the key custodian
       creates a new key and CSR and has the **same issuing CA** issue the
       certificate with the **same subject** (section 4, CSR route).
2. [ ] Trusted Publishers: add the new leaf `.cer` (GPO/Intune, section 5)
       **before** the first release signed with it; keep the old one until
       every device runs a build signed with the new one.
3. [ ] GitHub: replace `WINDOWS_SIGNING_CERT` and `..._PASSWORD`; set
       `WINDOWS_SIGNING_THUMBPRINT` to `<old>,<new>` (or only `<new>`).
4. [ ] Release as usual. Devices self-update to it; `apply-update.log`
       says "accepted a renewed signing certificate".
5. [ ] WDAC/AppLocker publisher rules need no change (same subject and CA).
6. [ ] After the old certificate expires: remove it from Trusted Publishers
       and from `WINDOWS_SIGNING_THUMBPRINT`. Old signatures stay valid
       because they are timestamped.

**If the issuing CA itself is renewed or replaced** (new CA certificate
thumbprint), self-update would refuse the first build signed under it.
Before that release, push the new issuing CA's SHA-1 thumbprint to every
device as a policy value (GPO Preferences → Registry, or Intune OMA-URI /
remediation script), then release:

```
HKLM\SOFTWARE\Policies\SecurityIQ\Agent
    AllowedUpdateIssuers   REG_MULTI_SZ   <new issuing CA thumbprint>
```

Only administrators can write under `HKLM\SOFTWARE\Policies`. The subject
must still match. Without the value, ship that one version as an MSI
(Intune supersedence / GPO); after it, self-updates work again. A change of
**subject** (legal entity renamed) always needs the MSI route, and a WDAC/
AppLocker rule update.

### Option: key in Azure Key Vault (stronger; needs approval)

The PFX route puts the private key on a GitHub-hosted runner for the length
of the job. The stronger design keeps it in **Azure Key Vault Premium**
(HSM-backed, non-exportable): create the key and CSR in Key Vault, have
AD CS sign the CSR, merge the certificate back into Key Vault, and let CI
sign through Key Vault with a federated (OIDC) identity that has only the
`sign` key permission, so no secret is stored in GitHub at all.

`signtool` cannot use a Key Vault key by itself. It needs a signing tool
such as Microsoft's `sign` CLI, AzureSignTool, or the Key Vault CNG/KSP
provider (an alternative is Microsoft Trusted Signing, which does not use
the internal CA). **None of these is approved** for this repository:
adding one is a supply-chain decision for the architect, recorded in
`docs/agent/decisions/`. Nothing in the workflow uses one today.

## 5. Trusted root and Trusted Publishers

- [ ] **Trusted Root:** domain-joined devices already trust the enterprise
      root through AD. **Entra-only / Intune-only devices** need it pushed:
      Intune → Devices → Configuration → *Trusted certificate* profile
      (root, then a second profile for the issuing CA into Intermediate).
- [ ] **Trusted Publishers:** add the code-signing **leaf** certificate
      (`.cer`, public part only):
  - GPO: Computer Configuration → Policies → Windows Settings → Security
    Settings → Public Key Policies → **Trusted Publishers** → Import.
  - Intune: custom OMA-URI profile,
    `./Device/Vendor/MSFT/RootCATrustedCertificates/TrustedPublisher/<THUMBPRINT>/EncodedCertificate`,
    String, value = base64 of the `.cer`.
- [ ] Update Trusted Publishers at each renewal (new thumbprint).

Verify on a device:

```
Get-AuthenticodeSignature 'C:\Program Files\SecurityIQ\securityiq-agent.exe' | Format-List Status, SignerCertificate, TimeStamperCertificate
signtool verify /pa /v "C:\Program Files\SecurityIQ\securityiq-agent.exe"
```

`Status` must be `Valid`.

## 6. Windows audit policy (logon events)

The agent reads logons from the Security log (4624, 4625, 4634, 4647).
Without "Audit Logon" success auditing it falls back to session polling
and loses detail.

GPO: Computer Configuration → Policies → Windows Settings → Security
Settings → **Advanced Audit Policy Configuration** → Audit Policies →
**Logon/Logoff**:

- [ ] **Audit Logon:** Success **and** Failure
- [ ] **Audit Logoff:** Success
- [ ] Security Options → **"Audit: Force audit policy subcategory settings
      (Windows Vista or later) to override audit policy category
      settings"** = Enabled
- [ ] Event Log → Security log maximum size ≥ 128 MB (so events are not
      overwritten between reads)

Intune: Settings catalog → **Auditing** → "Logon Logoff Audit Logon" =
Success and Failure, "Logon Logoff Audit Logoff" = Success.

Check: `auditpol /get /subcategory:"Logon","Logoff"`. The agent health
detail in the console says `security-log` when it is right.

## 7. WDAC / AppLocker

The MSI installs to `C:\Program Files\SecurityIQ\`:
`securityiq-agent.exe`, `install-agent.ps1`, `apply-update.ps1` (all
signed), `rules\baseline.json`. The service runs as LocalSystem.

**WDAC (App Control for Business):**

- [ ] Add a **Publisher** rule (issuing CA + leaf CN) for the agent:

  ```
  New-CIPolicy -FilePath siq.xml -ScanPath 'C:\Program Files\SecurityIQ' -Level Publisher -Fallback Hash -UserPEs
  Merge-CIPolicy -PolicyPaths .\base.xml, .\siq.xml -OutputFilePath .\merged.xml
  ```

  Publisher level (not FilePublisher with a version floor, not Hash) so
  self-updated binaries and renewals with the same subject stay allowed.
- [ ] The two `.ps1` files are signed by the same publisher, so with
      script enforcement they run in FullLanguage. Known gap: the patch
      module runs embedded Windows Update / uninstall PowerShell through
      `-EncodedCommand`; test patching on a WDAC pilot device.
- [ ] Deploy in **audit mode** on the pilot first; check Event Viewer →
      Applications and Services → Microsoft → Windows → CodeIntegrity →
      Operational (3076 audit) for anything SecurityIQ before enforcing.

**SecurityIQ's own App Control (decision 17, `APP-CONTROL.md`):** the
console can deploy two App Control policies with fixed SecurityIQ IDs
(base `{B7E4C2A1-5D3F-4E8B-9A61-3C5D2E7F0A11}`, supplemental
`{B7E4C2A1-5D3F-4E8B-9A61-3C5D2E7F0A12}`) in the multiple-policy format.
They sit next to any App Control policy deployed by Intune or Group
Policy, which SecurityIQ never touches; a program must be allowed by every
base policy. Supported: Windows 10 1903+, Windows 11, Server 2022+, not
Home. Break-glass for a device that cannot reach the console:
`release-app-control-breakglass.ps1 -Reason "<ticket>"` from the agent kit,
elevated; it removes only those two IDs and says whether a restart is
needed.

**AppLocker:**

- [ ] Executable, Windows Installer and Script rules, **Publisher**
      condition, publisher = the legal entity, product/file = `*`:

  ```
  Get-AppLockerFileInformation -Path 'C:\Program Files\SecurityIQ\*' |
    New-AppLockerPolicy -RuleType Publisher -User Everyone -Optimize -Xml > siq-applocker.xml
  ```

  and the same for the `.msi` (Windows Installer rules).

## 8. Antivirus / EDR coexistence (CrowdStrike Falcon, Microsoft Defender)

The agent hashes and scans files, watches processes and the network, and
can kill processes and isolate the host. Other security products will see
that. Make the exclusions **narrow**: never blind a product to the agent.

**On Defender (for SecurityIQ):**

- [ ] Process exclusion: `C:\Program Files\SecurityIQ\securityiq-agent.exe`
      (files the agent opens for hashing and scans are not re-scanned).
- [ ] Path exclusions for the agent's own working files only: `C:\ProgramData\SecurityIQ\spool\`,
      `C:\ProgramData\SecurityIQ\scan-cache.bin`.
- [ ] **Do not** exclude `C:\ProgramData\SecurityIQ\quarantine\` and do not
      exclude the whole state folder. Quarantined files are plain copies
      under a SYSTEM-only ACL; if Defender removes one, only the agent's
      RESTORE_FILE for that file fails, which is acceptable.
- [ ] Linux (MDE): process exclusion `/usr/bin/securityiq-agent`, path
      `/var/lib/securityiq/spool/`.

**On CrowdStrike Falcon (for SecurityIQ):**

- [ ] Start with **no** exclusion. Run the pilot; look for detections
      whose image is `securityiq-agent.exe` / `securityiq-agent`.
- [ ] Where needed, add **IOA exclusions** scoped to the agent's image path
      and the specific pattern (e.g. process termination, WFP/nftables
      changes during isolation). Avoid **Sensor Visibility exclusions**:
      they blind Falcon to everything the excluded process does.
- [ ] Falcon's own network containment and SecurityIQ isolation must not
      both be used on one device during an incident: agree in the runbook
      which one SOC uses.

**The reverse (in SecurityIQ policy, console):**

- [ ] `prevent.exclusions`: `C:\Program Files\CrowdStrike\*`,
      `C:\Windows\System32\drivers\CrowdStrike\*`,
      `C:\ProgramData\Microsoft\Windows Defender\*`,
      `C:\Program Files\Windows Defender\*`, `/opt/CrowdStrike/*`,
      `/opt/microsoft/mdatp/*`, `/var/opt/microsoft/mdatp/*`.
- [ ] `telemetry.exclude_process_names` only if their volume is a problem
      (e.g. `CSFalconService.exe`, `MsMpEng.exe`, `falcon-sensor`); keep
      them visible otherwise.
- [ ] Never send TERMINATE_PROCESS or QUARANTINE_FILE for the other
      products' files; the SOC runbook should say so.

## 9. Windows deployment

MSI properties (from `packaging/windows/agent.wxs`):

| Property | Required | Meaning |
| --- | --- | --- |
| `SERVER_URL` | first install | `https://securityiq.corp.example` (https only) |
| `CA_FILE` | yes, unless `ca.pem` is next to the `.msi` or a previous install left one | path of the PEM CA pin; without one the install fails with "No CA pin" |
| `ENROLMENT_TOKEN_FILE` | one of the two | path of a file holding the fleet token (preferred: only the path is on command lines). Local file: owned by SYSTEM/Administrators, writable by nobody else, deleted after enrolment; UNC: read and left alone |
| `ENROLMENT_TOKEN` | one of the two | the token itself; hidden from the MSI log, but visible on msiexec's own command line |
| `PURGE_STATE` | uninstall only | `1` also deletes `C:\ProgramData\SecurityIQ` |

No token: the agent installs but its service stays stopped until enrolled.
Upgrades keep the state and need no token.

```
msiexec /i securityiq-agent-1.2.3-x64.msi /qn SERVER_URL=https://securityiq.corp.example CA_FILE=C:\path\ca.pem ENROLMENT_TOKEN_FILE=C:\path\siq.token /l*v C:\Windows\Logs\SecurityIQ\install.log
```

### Intune Win32 (recommended)

- [ ] Download the release artefact `securityiq-agent-<ver>`; check
      `SHA256SUMS` (and `SHA256SUMS.asc`, section 11) and the MSI signature.
- [ ] In `scripts/deploy/intune/`: set `$Server` in `install.ps1` to the
      real URL; place `ca.pem` and `enrol.token` (fleet token of this
      wave, never committed); run `package.ps1` → `.intunewin`.
- [ ] App: install `install.cmd`, uninstall `powershell.exe -NoProfile
      -ExecutionPolicy Bypass -File uninstall.ps1`, install behaviour
      **System**, detection **custom script** `detect.ps1` (service running
      and enrolled), return code 3010 = soft reboot.
- [ ] Requirements: Windows 10 22H2+ / Windows 11 / Server 2019+, x64
      (arm64 MSI as a separate app).
- [ ] Assign to the pilot group (section 13). Upgrades: new app version
      with **supersedence** (update, not uninstall).

### Intune LOB MSI (only if Win32 is not possible)

Intune LOB apps upload the `.msi` alone, so `ca.pem` cannot travel next to
it. Set the command-line arguments to
`SERVER_URL=https://securityiq.corp.example CA_FILE=C:\ProgramData\SecurityIQ-ca\ca.pem ENROLMENT_TOKEN=<fleet token>`
and stage `ca.pem` at that path first with a platform script. The token
is then stored in the Intune app configuration and visible on msiexec's
command line: use Win32 if at all possible.

### GPO

- [ ] SYSVOL folder `\\<domain>\SYSVOL\<domain>\scripts\securityiq\` with
      the MSI, `ca.pem`, `deploy-securityiq-agent.ps1`
      (`scripts/deploy/gpo/`); token file per the script's header, ACL
      `Domain Computers` read only, never `Authenticated Users` write.
- [ ] Computer Startup Script → the `.ps1`; link the GPO to the pilot OU
      only.

## 10. Linux: GPG public key and repositories

The release pipeline publishes two signed repositories as workflow
artefacts (`repo-apt`, `repo-yum`; scripts in `scripts/sign/`). Copy each
artefact as-is to an internal HTTPS web server, e.g.
`https://repo.corp.example/securityiq/apt/` and `.../securityiq/el/`.

**Team GPG key** (key custodian, once):

- [ ] Generate on an offline/admin machine: `gpg --quick-gen-key
      "SecurityIQ Release <securityiq-release@corp.example>" rsa4096 sign 2y`,
      with a strong passphrase.
- [ ] Store `gpg --armor --export-secret-keys <FPR>` as secret
      `LINUX_GPG_PRIVATE_KEY`, the passphrase as `LINUX_GPG_PASSPHRASE`,
      the fingerprint as variable `LINUX_GPG_FINGERPRINT`. Keep an offline
      backup and a revocation certificate in the security safe.
- [ ] Publish the fingerprint on the intranet; devices check it.

**Ubuntu 22.04 / 24.04:**

```
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSLo /etc/apt/keyrings/securityiq-archive-keyring.gpg https://repo.corp.example/securityiq/apt/securityiq-archive-keyring.gpg
gpg --show-keys /etc/apt/keyrings/securityiq-archive-keyring.gpg     # fingerprint must match the published one
sudo tee /etc/apt/sources.list.d/securityiq.sources >/dev/null <<'EOF'
Types: deb
URIs: https://repo.corp.example/securityiq/apt
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/securityiq-archive-keyring.gpg
EOF
sudo apt-get update
```

**RHEL 9:**

```
sudo curl -fsSLo /etc/pki/rpm-gpg/RPM-GPG-KEY-securityiq https://repo.corp.example/securityiq/el/RPM-GPG-KEY-securityiq
gpg --show-keys /etc/pki/rpm-gpg/RPM-GPG-KEY-securityiq             # check the fingerprint
sudo rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-securityiq
sudo tee /etc/yum.repos.d/securityiq.repo >/dev/null <<'EOF'
[securityiq]
name=SecurityIQ endpoint agent
baseurl=https://repo.corp.example/securityiq/el/$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-securityiq
EOF
```

Then enrol and install (the token never on a command line):

```
sudo install -d -m 0755 /etc/securityiq
sudo install -m 0644 ca.pem /etc/securityiq/ca.pem
sudo install -m 0600 /dev/null /etc/securityiq/enrol.env
sudoedit /etc/securityiq/enrol.env
#   SECURITYIQ_SERVER=https://securityiq.corp.example
#   SECURITYIQ_ENROLMENT_SECRET=<fleet token>
#   SECURITYIQ_CA_FILE=/etc/securityiq/ca.pem
sudo apt-get install -y securityiq-agent      # or: sudo dnf install -y securityiq-agent
systemctl status securityiq-agent
```

The post-install step enrols, starts the service and deletes `enrol.env`.

**Key rotation:** publish the new public key next to the old one (both in
the keyring file / both `gpgkey=` URLs), switch the CI secret, wait for a
release, then remove the old key.

### Ansible (alternative to manual steps)

```yaml
- hosts: securityiq_pilot
  become: true
  vars:
    siq_server: https://securityiq.corp.example
    siq_token: "{{ vault_siq_fleet_token }}"     # ansible-vault, never plain text
    siq_gpg_fingerprint: "<40-hex fingerprint published on the intranet>"
  tasks:
    - name: apt key and source
      when: ansible_os_family == "Debian"
      block:
        - ansible.builtin.get_url:
            url: https://repo.corp.example/securityiq/apt/securityiq-archive-keyring.gpg
            dest: /etc/apt/keyrings/securityiq-archive-keyring.gpg
            mode: "0644"
        - ansible.builtin.copy:
            dest: /etc/apt/sources.list.d/securityiq.sources
            mode: "0644"
            content: |
              Types: deb
              URIs: https://repo.corp.example/securityiq/apt
              Suites: stable
              Components: main
              Signed-By: /etc/apt/keyrings/securityiq-archive-keyring.gpg
    - name: yum key and repo
      when: ansible_os_family == "RedHat"
      block:
        - ansible.builtin.rpm_key:
            key: https://repo.corp.example/securityiq/el/RPM-GPG-KEY-securityiq
            fingerprint: "{{ siq_gpg_fingerprint }}"
        - ansible.builtin.yum_repository:
            name: securityiq
            description: SecurityIQ endpoint agent
            baseurl: https://repo.corp.example/securityiq/el/$basearch
            gpgcheck: true
            repo_gpgcheck: true
            gpgkey: https://repo.corp.example/securityiq/el/RPM-GPG-KEY-securityiq
    - ansible.builtin.file: { path: /etc/securityiq, state: directory, mode: "0755" }
    - ansible.builtin.copy: { src: files/ca.pem, dest: /etc/securityiq/ca.pem, mode: "0644" }
    - ansible.builtin.stat: { path: /var/lib/securityiq/controlplane.json }
      register: siq_enrolled
    - name: enrolment env (removed by the package after enrolment)
      ansible.builtin.copy:
        dest: /etc/securityiq/enrol.env
        mode: "0600"
        content: |
          SECURITYIQ_SERVER={{ siq_server }}
          SECURITYIQ_ENROLMENT_SECRET={{ siq_token }}
          SECURITYIQ_CA_FILE=/etc/securityiq/ca.pem
      no_log: true
      when: not siq_enrolled.stat.exists
    - ansible.builtin.package: { name: securityiq-agent, state: present }
    - ansible.builtin.service: { name: securityiq-agent, state: started, enabled: true }
```

Ansible on Windows (`win_package` with the MSI, `CA_FILE` and
`ENROLMENT_TOKEN_FILE`) works too, but Intune/GPO is preferred there.

## 11. Verify what you deploy

- [ ] `sha256sum -c SHA256SUMS` and
      `gpgv --keyring ./securityiq-archive-keyring.gpg SHA256SUMS.asc SHA256SUMS`
- [ ] Windows: `signtool verify /pa /v` on the `.msi` (section 5)
- [ ] RHEL: `rpm -K securityiq-agent-*.rpm` → `digests signatures OK`
- [ ] apt: `apt-get update` with no `NO_PUBKEY` / `not signed` warning

## 12. OS notes

| | Ubuntu 22.04 | Ubuntu 24.04 | RHEL 9 |
| --- | --- | --- | --- |
| `nftables` (isolation) | `apt install nftables` (package recommends it) | same | installed |
| DNS events (`dns_query`) | **no** (systemd 249; resolved monitor needs 252+) | yes, through systemd-resolved; queries that bypass resolved are not seen | **no** (resolved off by default) |
| Cut of existing TCP flows on isolation | needs `CONFIG_INET_DIAG_DESTROY` | same | same; check the kernel config |
| SELinux | n/a | n/a | enforcing works; agent runs `unconfined_service_t` (below) |

- **`CONFIG_INET_DIAG_DESTROY`:** check with
  `grep CONFIG_INET_DIAG_DESTROY /boot/config-$(uname -r)`. When it is
  `y`, isolation closes open TCP connections at once (SOCK_DESTROY).
  When missing, isolation still blocks all traffic, but programs with an
  open connection only notice when it times out; the `response_action`
  event reports the flow-cut error. Record the result per OS in the pilot.
- **DNS limitation:** on 22.04 and RHEL 9 there are no DNS events; network
  events still show destination IPs. Do not enable systemd-resolved on
  RHEL just for this without the Linux team's agreement.
- **SELinux (RHEL 9):** leave it enforcing. Without extra policy the agent
  runs unconfined. A reference module that confines it
  (`packaging/linux/selinux/`, **untested**) can be trialled in permissive
  mode on pilot hosts; see its README. **Self-update keeps the label:**
  the agent unit runs `restorecon` on `/usr/bin/securityiq-agent` before
  every start (`ExecStartPre=-+/usr/sbin/restorecon ...`), the module labels
  the updater's `securityiq-agent.new` as `securityiq_exec_t` when it is
  created, and the `.fc` covers `.new` and `.previous`. Pilot check after a
  self-update: `ls -Z /usr/bin/securityiq-agent` shows `securityiq_exec_t`
  and `ps -eZ | grep securityiq` shows `securityiq_t`.
- **Patching hosts:** if the agent will install OS updates, enable the
  `patch-override.conf` drop-in (`packaging/README.md`, section 5).
- **firewalld / ufw:** the agent's isolation uses its own nftables table;
  test that a `firewall-cmd --reload` or `ufw reload` on a pilot host does
  not remove it while isolated.

## 13. Pilot (10–20 devices, 2–3 weeks)

**Composition** (named owners who agree to be in it):

- [ ] 6–10 Windows: Windows 11 laptops (on-site and VPN), 1–2 Windows 10,
      1 Server 2019/2022; at least one with WDAC/AppLocker enforced, all
      with CrowdStrike and/or Defender as in production
- [ ] 4–8 Linux: Ubuntu 22.04, Ubuntu 24.04, RHEL 9 (one with the SELinux
      module in permissive mode), at least one patching host
- [ ] IT and security team devices first; no executive or production
      plant/OT devices

**Before:**

- [ ] Sections 1–12 done for the pilot scope; GPO/Intune scoped to a pilot
      group only
- [ ] One fleet token: `max_devices` = pilot size, expiry 14 days
- [ ] Snapshots for VMs; rollback steps (section 14) printed for the
      service desk
- [ ] Service desk briefed: name of the agent, who to call

**Week 1 (observe):**

- [ ] Every device appears in the console, health green, signature
      `Valid` on Windows
- [ ] Events arrive: process, network, file, logon (good and bad sign-in),
      DNS where supported
- [ ] Resource use per device under **2% average CPU, 150 MB memory**
      (Task Manager / `systemctl status`, `top`) at idle and during a scan
- [ ] No new CrowdStrike / Defender detections or WDAC blocks for the
      agent; no user complaints (boot time, battery, VPN)

**Week 2 (act, on 2–3 designated devices only):**

- [ ] Kill a test process, quarantine and restore a test file
- [ ] Isolate and release (console access ready); confirm VPN behaviour
      while isolated
- [ ] One self-update from the console; one MSI/package upgrade
- [ ] One patch run on the patching host

**Exit criteria:** all of the above pass, no unresolved P1/P2 issue, sign-off
by infra and security operations. Then waves of 10%, 30%, 100% with one
fleet token per wave.

**Stop and roll back if:** a device fails to boot or loses network outside
an intended isolation, CPU/memory budget is exceeded for a day, or another
security product is impaired.

## 14. Uninstall and rollback

| Platform | Remove, keep enrolment state | Remove everything |
| --- | --- | --- |
| Windows (Intune) | uninstall assignment (`uninstall.ps1`) | add `PURGE_STATE=1` |
| Windows (manual) | `msiexec /x securityiq-agent-<ver>-x64.msi /qn` | `... PURGE_STATE=1` |
| Ubuntu | `sudo apt-get remove securityiq-agent` | `sudo apt-get purge securityiq-agent` |
| RHEL 9 | `sudo dnf remove securityiq-agent` | then `sudo rm -rf /etc/securityiq /var/lib/securityiq` |

- [ ] **Uninstall protection (lane agentctl, `AGENT-CONTROL-GUARDRAILS.md`
      A.3).** An enrolled agent refuses removal without an **uninstall
      token** for that device: Agent Fleet → Guardrails → request
      "Uninstall / stop token" (one person, `endpoint:agent_manage`),
      approved by another (`response:approve`); copy the token (valid 15 min
      to 24 h) into a root/SYSTEM-only file on the device. Then:
      Windows `msiexec /x … UNINSTALL_TOKEN_FILE=C:\path\siq.token`
      (Intune: `uninstall.token` next to `uninstall.ps1`); Linux
      `sudo SECURITYIQ_UNINSTALL_TOKEN_FILE=/root/siq.token apt-get remove securityiq-agent`
      (or `dnf remove`, `install.sh --uninstall`). Without a valid token the
      package transaction fails with the reason and the attempt is reported
      (`agent_tamper uninstall_refused`). A device that cannot reach the
      console: request "Offline break-glass code" (two people), read the
      20-character code to the person at the device and use
      `UNINSTALL_CODE=…` / `SECURITYIQ_UNINSTALL_CODE=…` instead; each code
      works once. Mass decommissioning: turn uninstall protection off for the
      tenant (Guardrails → settings `uninstall_protection: false`), then
      back on. Upgrades never need a token. Check a token on the device with
      `securityiq-agent authorize-uninstall --token-file <file> --purpose stop`
      (exit 0 allows, 4 refuses).
- [ ] **Isolated device:** release isolation from the console **before**
      uninstalling. See section 14a: uninstalling does **not** release it.
- [ ] **Roll back to an older version:** downgrades are refused. Uninstall
      keeping state, install the older MSI/package; the device stays
      enrolled. A failed self-update rolls itself back after 5 minutes.
- [ ] **Remove everything** means the device must enrol again with a new
      token; also retire it in the console.
- [ ] Revoke the wave's fleet token in the console if the wave is stopped.
- [ ] Linux repos: remove `/etc/apt/sources.list.d/securityiq.sources` +
      keyring, or `/etc/yum.repos.d/securityiq.repo` +
      `rpm -e gpg-pubkey-<keyid>`.
- [ ] SELinux module (if trialled): `packaging/linux/selinux/README.md`,
      "Remove".

## 14a. Isolation and uninstall; break-glass release

**Decision.** Removing the agent never releases a network isolation. A
contained device stays contained if someone (or something, e.g. malware
with admin rights) uninstalls the agent; release is done **centrally**,
from the console (`RELEASE_ISOLATION`), or by IT with the **break-glass**
script below. This is the usual EDR behaviour (a contained host must not be
uncontainable by removing the sensor).

| | What stays after uninstall | How the uninstall tells you |
| --- | --- | --- |
| Windows (MSI, `install-agent.ps1 -Uninstall`) | The WFP provider "SecurityIQ Endpoint Agent" `{5E1A3C2B-7D4F-4B8E-9A61-0C2D3E4F5A6B}`, its sublayer `{...5A6C}` and filters are **persistent**: they survive uninstall and reboot. Netsh fallback: the `SecurityIQ-Isolation` firewall rules and the blocking profile policy stay. | MSI log (and a warning box with a UI): "SecurityIQ: WARNING: this device is NETWORK-ISOLATED"; Application log, source `SecurityIQ Agent Setup`, event **9110**; `C:\Windows\Logs\SecurityIQ\uninstall.log`. With `PURGE_STATE=1` the isolation records are kept in `C:\Windows\Logs\SecurityIQ\retained-isolation\` for the break-glass script. |
| Linux (apt/dnf remove, `install.sh --uninstall`) | The `inet securityiq_isolation` nftables table stays loaded **until the next reboot** (nftables rules are not persistent, and no agent re-applies them). A reinstalled agent with kept state re-isolates from `isolation-intent.json`. | stderr of the package command: "WARNING: this host is NETWORK-ISOLATED"; syslog/journal, tag `securityiq-agent`, `auth.warning`. |

**Preferred recovery:** reinstall the same version keeping state (the device
is still enrolled; the agent re-applies the isolation and reports in), then
release from the console.

### Break-glass (console cannot release)

Use only with a ticket and the SOC's approval, at the device's console or an
out-of-band tool that does not need the blocked network. Both scripts are
in the release artefact (`release-isolation-breakglass.ps1`, Authenticode-
signed; `release-isolation-breakglass.sh`) and in `scripts/windows/`,
`scripts/linux/`. They refuse without a reason, remove **only** SecurityIQ
objects, log everything, and move the agent's isolation record aside
(`isolation-intent.json.breakglass-<time>`) so a reinstalled or restarted
agent does not isolate again. If the agent is still installed and running,
they refuse unless told to stop it (it is started again afterwards).

**Windows** (elevated Windows PowerShell):

```
powershell -NoProfile -ExecutionPolicy Bypass -File .\release-isolation-breakglass.ps1 -Reason "INC0012345 agent removed while isolated, approved by <SOC lead>" -ListOnly
powershell -NoProfile -ExecutionPolicy Bypass -File .\release-isolation-breakglass.ps1 -Reason "INC0012345 agent removed while isolated, approved by <SOC lead>"
```

It saves a `netsh wfp show filters` dump as evidence, lists every filter
from the WFP engine itself (`FwpmFilterEnum0`; the netsh dump was seen to
omit filters, so it never decides) and keeps those whose provider is
`{5E1A3C2B-7D4F-4B8E-9A61-0C2D3E4F5A6B}`; deletes exactly those by key in
one WFP transaction, then the SecurityIQ sublayer and provider (netsh and
the NetSecurity cmdlets cannot delete another provider's WFP objects, so it
calls `fwpuclnt.dll`); removes `SecurityIQ-Isolation` firewall rules
with `Remove-NetFirewallRule` and restores the profiles from `isolation.json`
(`-RestoreDefaultPolicy` sets Windows' default when that record is gone).
Switches: `-ListOnly`, `-StopAgent`. Log:
`C:\Windows\Logs\SecurityIQ\breakglass-<UTC time>.log` (plus the netsh dump);
Application log, source `SecurityIQ Break-Glass`: **9101** released (Warning),
**9102** nothing to release, **9103** failed or refused. Exit codes 0 / 1 /
2 (no reason, not elevated) / 3 (agent running).

**Linux** (root):

```
sudo ./release-isolation-breakglass.sh --reason "INC0012345 agent removed while isolated, approved by <SOC lead>" --list
sudo ./release-isolation-breakglass.sh --reason "INC0012345 agent removed while isolated, approved by <SOC lead>"
```

It logs `nft -a list table inet securityiq_isolation`, deletes that one
table and nothing else, and moves `/var/lib/securityiq/isolation-intent.json`
aside. Options: `--list`, `--stop-agent`, `--state-dir`. Log:
`/var/log/securityiq/breakglass.log`; syslog/journal tag
`securityiq-breakglass` (`journalctl -t securityiq-breakglass`). Same exit
codes as Windows.

**Afterwards:** the console still shows the device as isolated. If the agent
is installed again, send `RELEASE_ISOLATION` from the console to reconcile;
otherwise retire the device or note the ticket on it. Forward the break-
glass events (9101/9103, `securityiq-breakglass`) to the SIEM: every use
must match a ticket.
