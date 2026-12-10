# Patch lane: VM test guide — signed software packages (SR-08)

Target: Windows Server 2022/2025 or Windows 11 VM, elevated PowerShell, the
agent built from `lane/patch`, a devcp control plane (`cmd/devcp/README.md`).
Record every result in the PR.

## 0. Build and unit tests on the VM

```powershell
cd agent\securityiq-agent
go test ./internal/modules/software/ ./internal/modules/patch/...
go build -o $env:TEMP\siq-agent.exe ./cmd/agent
```

All must pass. `TestPackageChangedDuringVerificationRefused` takes the
"locked file" branch on Windows (the write is refused by the share mode).

## 1. Test packages

Use one real vendor MSI that is Authenticode-signed (for example the 7-Zip
x64 MSI, signer CN `Igor Pavlov`; check with
`Get-AuthenticodeSignature .\7z.msi | % { $_.SignerCertificate.Subject }`).
Make two more from it:

```powershell
# Unsigned: an MSI built with WiX, or strip the signature
Copy-Item .\7z.msi .\unsigned.msi
& "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" remove /s .\unsigned.msi
# Tampered: change one byte after signing (keeps the signature block)
Copy-Item .\7z.msi .\tampered.msi
$b = [IO.File]::ReadAllBytes("$PWD\tampered.msi"); $b[0x2000] = $b[0x2000] -bxor 0xFF
[IO.File]::WriteAllBytes("$PWD\tampered.msi", $b)
Get-AuthenticodeSignature .\tampered.msi   # expect HashMismatch
```

Read each ProductCode (Orca, or
`(New-Object -ComObject WindowsInstaller.Installer).OpenDatabase($p,0).OpenView("SELECT Value FROM Property WHERE Property='ProductCode'")`).
Upload each to devcp as a software package with a manifest whose sha256 and
size match the file, `uninstall.msi_product_code` = its real ProductCode.

## 2. Cases

| # | Package, manifest, policy | Expected `INSTALL_SOFTWARE` result |
| --- | --- | --- |
| 1 | `7z.msi`, `product.publisher` = `Igor Pavlov`, default policy | `succeeded`; output `signature: valid`, `signer: Igor Pavlov`, `msi_product_code` = real code; product installed |
| 2 | case 1 then `UNINSTALL_SOFTWARE` | `succeeded`; product removed |
| 3 | `7z.msi`, `product.publisher` = `Microsoft Corporation` | `failed`, "package refused: the package is signed by \"Igor Pavlov\", not by \"Microsoft Corporation\""; nothing installed |
| 4 | `7z.msi`, policy `software.allowed_publishers: ["Mozilla Corporation"]` | `failed`, "not in software.allowed_publishers" |
| 5 | `7z.msi`, policy `allowed_publishers: ["Igor Pavlov"]` | `succeeded` |
| 6 | `unsigned.msi`, default policy | `failed`, "not signed and software.require_signed_packages is on (TRUST_E_NOSIGNATURE …)" |
| 7 | `unsigned.msi`, policy `require_signed_packages: false`, no `product.publisher` | `succeeded`; output `signature: unsigned` |
| 8 | `tampered.msi` (manifest sha256 of the tampered file), any policy | `failed`, "signature is not valid: TRUST_E_BAD_DIGEST …" |
| 9 | `7z.msi`, manifest `uninstall.msi_product_code` = another product's code | `failed`, "ProductCode … does not match the manifest's" |
| 10 | `7z.msi`, policy `deny: ["7-Zip*"]`, manifest `product.name` = "Harmless" | `failed`, "the package's own product name … is denied" |
| 11 | Offline revocation: block the VM's internet, clear the URL cache (`certutil -urlcache * delete`), install `7z.msi` | `failed`, `CRYPT_E_REVOCATION_OFFLINE` or `CERT_E_REVOCATION_FAILURE` (fail closed; note it) |

For every refused case check that no `msiexec` ran (Event Viewer →
Application, source MsiInstaller, no new 1040/11707 events) and that
`installed_software.json` in the state directory did not change.

## 3. Lock across msiexec

While case 1 is installing (use a large MSI, or watch with Process Monitor):

```powershell
$p = "C:\ProgramData\SecurityIQ\artifacts\ARTIFACT_KIND_SOFTWARE_PACKAGE\<id>\package.msi"
[IO.File]::OpenWrite($p)          # expect: being used by another process
Rename-Item $p x.msi              # expect: refused
Rename-Item (Split-Path $p) y     # expect: refused (parent folder)
```

Expected: all three fail while the install runs, and msiexec still reads the
package (exit 0). If msiexec instead fails with 1619 ("could not be
opened"), the Windows Installer service needs a share mode we deny: record
the Process Monitor CreateFile line for `package.msi` and report it.

Junction check: replace the package's folder with a junction to a copy
(as admin, agent stopped), start the agent and install: expect `failed`,
"path resolves to … (a link or junction)".

## 4. Windows Update script

Run `INSTALL_PATCHES` or wait for an assessment. While `powershell.exe`
runs `wua.ps1` (Process Explorer shows it), try
`[IO.File]::OpenWrite("C:\ProgramData\SecurityIQ\modules\patch\wua.ps1")`:
expect "being used by another process". The assessment must still finish
with a `patch_status` report.

## 5. Budget

Note agent CPU and private bytes before, during and after case 1
(`Get-Process securityiq-agent | select CPU,PM`). Hashing runs twice through
the file; a 200 MB package should add no more than a few MB of memory.
