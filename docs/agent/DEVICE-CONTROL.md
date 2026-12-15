# Device control (USB and removable media): design (batch F1)

Lane: devctl · Status: design for `lane/devctl` · Decision 14 item 4 ·
15 Dec 2026

This replaces **CrowdStrike Falcon Device Control** and **ManageEngine
Device Control Plus** on Quest Global's internal, managed devices with the
agent module **`devicecontrol`**, its control-plane routes and the console
**Device Control** section.

Everything runs in **user mode** (CLAUDE.md rule 5): no kernel driver, no
kext, no system extension, no filter driver, no blocking eBPF. The Go code is
standard library only (no cgo, no third-party module). That choice decides
what can and cannot be enforced, and section 1 says so first.

## 1. What this does NOT do compared with the incumbents

These are real gaps, not roadmap promises.

| Incumbent has | SecurityIQ batch F1 | Consequence |
| --- | --- | --- |
| A kernel filter driver that decides **before** the device is mounted, on every OS | **Windows:** the documented device-installation and removable-storage policies plus disabling the device node (user mode). **Linux:** the USB sysfs `authorized` interface, `BLKROSET` and read-only remount. **macOS:** monitoring only, then unmount/eject of a blocked disk **after** it mounted | On macOS a blocked USB disk is visible for a moment (typically 1–3 s) before it is ejected; a fast copy in that window is possible. On Linux a device that arrives while the agent is stopped is not blocked until the agent starts (unless the opt-in strict mode is on, section 5.2). |
| macOS pre-mount blocking (Endpoint Security / system extension) | **None.** It needs an Endpoint Security system extension and Apple's entitlement; we build neither (rule 5) | The macOS gap is stated in the coverage map and REPLACEMENT-PLAN.md. MDM restrictions (for example a configuration profile that disables external media) remain the only pre-mount control on macOS |
| Per-file content inspection, file-type rules, shadow copies of written files (DLP) | **None** | Device control decides per device and class, never per file |
| Per-user policies from the directory (AD groups) | Per **device group** (the server composes the group's override into that group's signed policy) | "Engineering may use USB" is expressed as a device group, not a user group |
| Read-only per device on Windows | Windows `read_only` is **class-wide** (the removable-storage policy has no per-device scope) | On Windows an allow-listed disk under a `read_only` class is also read-only; make the class `block` and allow-list the device to give it full access |
| Bluetooth control of every profile | **Bluetooth file transfer (OBEX Object Push and File Transfer)** only; Bluetooth keyboards, mice and headsets are never touched | Other Bluetooth data paths (PAN networking, vendor profiles) are not controlled |
| An end-user pop-up on every OS | Windows shows the policy's text in its own "installation prevented" dialog. Linux and macOS record the text in the event; there is no pop-up (it would need a per-session helper) | Users on Linux and macOS see the device not work, without an explanation on screen |
| Tamper protection of the policy at kernel level | A local administrator can undo the OS settings by hand. The agent re-applies its last verified state at its next start and reports the drift as `device_blocked` failures | Same trust boundary as the rest of the agent: an administrator on the device is not contained |

What we gain: one signed policy and one command key for all of it, the same
two-person approval as every other device change for exceptions, and every
connection, block and exception as a `security_event` next to the rest of
the endpoint telemetry.

## 2. Classes, actions and precedence

Each device is classified once into one `device_class`:

| Class | Meaning | Detected from |
| --- | --- | --- |
| `mass_storage` | USB disks, card readers | USB interface class 0x08; Windows `USBSTOR`/disk under a USB parent; macOS IOUSB + IOMedia removable |
| `mtp` | Phones, media players, cameras (MTP, PTP) | USB class 0x06, an interface named "MTP"; Windows WPD class |
| `cd_dvd` | Optical drives (any bus) | USB class 0x08 subclass 0x02/0x05; Windows CD-ROM class; Linux `sr*` |
| `bluetooth` | Bluetooth **file transfer** (OBEX) | Windows `BTHENUM\{00001105-…}` / `{00001106-…}` service nodes; Linux and macOS: the Bluetooth adapter is reported, OBEX use is not detectable (monitor only) |
| `printer`, `audio`, `video`, `smart_card`, `network` | As named | USB class 0x07, 0x01, 0x0e, 0x0b, 0x02/0x0a/0xe0 |
| `hid` | Keyboards, mice, other human-interface devices | USB class 0x03 |
| `hub` | USB hubs | USB class 0x09 |
| `other` | Everything else | — |

Actions: `allow`, `audit` (allow and report), `read_only` (`mass_storage` and
`cd_dvd` only; refused elsewhere), `block`.

Precedence for one device (first match wins):

1. **Protected**: a device with any `hid` or `hub` interface, the disk that
   holds the operating system or the agent's state directory, and any
   network adapter while no valid `devicecontrol` state is applied → allow.
   A policy that sets `hid` or `hub` to anything but `allow` is refused as a
   whole.
2. An unexpired **temporary exception** for this host matching
   `vid:pid:serial` (or `vid:pid` when granted without a serial) → allow.
3. The **allow list** (`vid:pid:serial` before `vid:pid`) → allow.
4. An **approved encrypted model** (`vid:pid`, `mass_storage` only) → allow.
5. The class action: `classes[class]`, else `default_action` for the
   removable data classes (`mass_storage`, `mtp`, `cd_dvd`, `bluetooth`,
   `other`). `printer`, `audio`, `video`, `smart_card` and `network` follow
   only an explicit `classes` entry, never `default_action`, so a broad
   default can never take away a printer, a headset or the network.

`mode: audit` evaluates exactly the same way but changes nothing: a would-be
block is reported as `device_blocked` with `response_status: detected`.

## 3. How policy reaches enforcement (rule 7)

Rule 7: device state changes only inside a verified command handler. Policy
is data; a **command** turns it into enforcement.

```
 operator (config:write)                 control plane                         agent devicecontrol
 ───────────────────────                 ─────────────                         ───────────────────
 edit base policy / group override ──►  device_control_policy (audited)
 Publish (group G) ───────────────────► compose base + override(G)
                                         publish policy version (other
                                         sections kept), section text S
                                         for every active device of G that
                                         runs devicecontrol:
                                           issue APPLY_DEVICE_CONTROL
                                           {policySha256: sha256(S)} ──────► Verifier (signature, device,
                                                                             expiry, replay) → Execute:
                                                                             held section hash == sha?
                                                                               yes → apply, persist, succeeded
                                                                               no  → accepted; applied when the
                                                                                     policy carrying S arrives
                                                                                     (≤ 30 min), then completed
 reconcile (cron, 2 min): a device whose target section hash differs
 from its last APPLY (or that lost its section: REMOVE_DEVICE_CONTROL)
 gets a new command; at most one per hash per 30 min
```

- The command carries **only the hash** of the section it authorises. The
  agent enforces a section only when the command's hash equals the SHA-256
  of the exact signed section bytes it holds. A policy update alone never
  changes the device; a command alone never brings new rules.
- The agent persists the applied state (`applied.json`: command id, hash,
  section bytes) under its StateDir. At **start** it re-applies that last
  verified command state, not the newest policy (the same rule as isolation
  re-apply). A newer policy waits for its own command.
- Continuing enforcement of an applied state on newly arrived devices (the
  device watcher blocking a USB stick plugged in later) is the effect of that
  verified command, exactly like `respond` terminating new processes that
  match a verified `BLOCK_HASH` entry.
- `REMOVE_DEVICE_CONTROL` undoes everything the module recorded in
  `enforced.json` (registry values it wrote, device nodes it disabled,
  interfaces it de-authorised, devices it set read-only) and deletes
  `applied.json`. The module then only monitors.

## 4. Temporary exceptions

`ALLOW_DEVICE_TEMPORARILY {device: "vvvv:pppp[:serial]", expiresAt}`:

- Requested by one person as a response action (`/api/v1/response/actions`,
  type `ALLOW_DEVICE_TEMPORARILY`, target the endpoint), approved by a
  **different** person, then executed: the existing gated approval flow. The
  approval is bound to its exact parameters (SR-02) and spent by one command
  (single use, `agent_approval_use`). The command is signed for one device.
- The server refuses an `expiresAt` in the past or more than
  `max_exception_hours` (policy, default 24, at most 168) ahead; the agent
  refuses more than 7 days ahead whatever the server says.
- The agent stores the exception in `exceptions.json`, re-evaluates the
  matching present devices at once (re-enabling a disabled node,
  re-authorising an interface), and **removes the exception at `expiresAt`
  by its own clock, online or offline** (checked every 5 s and at start).
  Expiry re-evaluates the device (a still-attached disk is blocked again) and
  emits `response_action` with `raw_event.trigger: "exception_expired"` and
  the grant's command id.
- `REVOKE_DEVICE_EXCEPTION {device}` (no approval: it only tightens) ends it
  early.

## 5. Enforcement per OS

### 5.1 Windows (user mode, `syscall` only)

| Action | Mechanism |
| --- | --- |
| Device inventory | SetupAPI (`SetupDiGetClassDevsW` over present devices, `SetupDiGetDeviceRegistryPropertyW` for hardware IDs, compatible IDs, class GUID, friendly name, `SetupDiGetDeviceInstanceIdW` for the serial part), polled every `poll_interval_seconds` |
| `block` (present device) | `CM_Locate_DevNodeW` + `CM_Disable_DevNode` (cfgmgr32) on that device's node, recorded so REMOVE or an exception re-enables it (`CM_Enable_DevNode`) |
| `block` (new installs) | Device Installation Restriction policy under `HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions`: `DenyDeviceIDs` with the blocked classes' compatible IDs (`USB\Class_08`, `USB\Class_06`, `BTHENUM\{00001105-0000-1000-8000-00805f9b34fb}`, …), `AllowDeviceIDs` / `AllowInstanceIDs` for the allow list, encrypted models and exceptions, `AllowDenyLayered = 1` so allow wins, and `DeniedPolicy\SimpleText` / `DetailText` = `notify_text` |
| `read_only` | Removable Storage Access policy `HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}\Deny_Write = 1` (removable disks) and `{53f56308-b6bf-11d0-94f2-00a0c91efb8b}` (CD/DVD) |
| `block` CD/DVD | Same key with `Deny_Read = 1` and `Deny_Write = 1` |

Only values the module wrote are recorded and removed; values set by Group
Policy or MDM before are read first and never deleted (if one is present,
the module leaves that key alone and reports it in health).

### 5.2 Linux

| Action | Mechanism |
| --- | --- |
| Inventory | `/sys/bus/usb/devices/*` (idVendor, idProduct, serial, bDeviceClass, interfaces' bInterfaceClass, product, manufacturer), polled; block devices under each USB device from `/sys/block/*/device` links |
| `block` | Write `0` to the **interface** `authorized` file of the blocked function (`1-2:1.0/authorized`), so a composite keyboard+storage device keeps its keyboard; the whole device (`1-2/authorized`) only when every interface is blocked |
| `read_only` | `BLKROSET` ioctl on the disk and its partitions, then `mount(2)` with `MS_REMOUNT|MS_RDONLY` on every mount of them (from `/proc/self/mountinfo`) |
| strict mode (opt-in, `linux_strict: true`) | `authorized_default = 0` on every root hub while enforcing, so a new device is not authorised until the agent has evaluated it; the agent authorises HID and hubs at once. Off by default: with it on, a crashed agent leaves new USB devices (keyboards included) unauthorised until it restarts. Stop restores `authorized_default = 1` |

### 5.3 macOS (monitoring plus eject; no pre-mount block)

| Action | Mechanism |
| --- | --- |
| Inventory | `/usr/sbin/ioreg -a -r -c IOUSBHostDevice -l` (plist) and `/usr/sbin/diskutil list -plist external` |
| `block` (`mass_storage`, `cd_dvd`) | `/usr/sbin/diskutil eject <diskN>` **after** it mounted (fixed arguments; the disk identifier is validated as `^disk[0-9]+$` from diskutil's own output) |
| `read_only` | `diskutil unmountDisk <diskN>` then `diskutil mount readOnly <diskNsM>` for each volume |
| `block` other classes | **Not possible** in user mode: reported as `device_blocked` with `response_status: failed` and `raw_event.reason: "unsupported_on_macos"` |

## 6. Fail safe and break glass

- A missing `devicecontrol` section means monitoring only. An invalid one is
  refused as a whole (`PolicyAck.module_errors`) and the previous one stays.
  `APPLY_DEVICE_CONTROL` for a refused section fails at once with the
  refusal reason.
- HID and hub devices are never blocked; nor is the boot/system disk, the
  disk holding the agent's StateDir, or (without valid state) a network
  adapter. On Windows the module never writes `DenyDeviceClasses` for the
  keyboard, mouse, HID, USB or disk-drive setup classes (a unit test pins the
  exact IDs it may deny).
- Corrupt `applied.json` → the module enforces nothing, reports `degraded`,
  and waits for the server's next `APPLY_DEVICE_CONTROL` (never "block
  everything").
- **Break glass, online:** console *Device Control → device → Break glass*
  (config:write, reason required, audited) issues `REMOVE_DEVICE_CONTROL`; no
  approval is needed, because it only removes restrictions. The reconcile
  sweep does **not** undo it: the same section is applied again only by a new
  publish or the console's *Re-apply* for that device.
- **Break glass, offline:** a local administrator stops the agent service,
  deletes `<state>/modules/devicecontrol/applied.json`, and undoes the OS
  settings with the OS's own tools (Windows: delete the values listed in
  `enforced.json` under the two policy keys and re-enable the device in
  Device Manager; Linux: `echo 1 > …/authorized` for the listed interfaces
  and `blockdev --setrw`). On start the agent then only monitors until the
  server sends a new `APPLY_DEVICE_CONTROL`. The agent itself never removes
  enforcement because of a local file or switch (rule 7).

## 7. Contract changes (proposal `proposals/devctl-contracts.md`)

1. **Events (schema 2.4.0):** `events.Device` (`device`: `vendor_id`,
   `product_id`, `serial`, `device_class`, `bus`, `name`, `instance_id`,
   `mount_point`); new type `device_disconnect`; `device_blocked` and
   `device_disconnect` require `device`; `device_connect` validates `device`
   when present (macOS mount events from telemetry carry none). Proto
   `Device device = 17`.
2. **Commands:** `APPLY_DEVICE_CONTROL {policySha256}`,
   `REMOVE_DEVICE_CONTROL`, `ALLOW_DEVICE_TEMPORARILY {device, expiresAt}`
   (approval; agent operation in the server catalogue),
   `REVOKE_DEVICE_EXCEPTION {device}`; parameter kind `usb_device_id`.
3. **Policy section** `devicecontrol` (CONTRACTS.md).

## 8. Server and console

- `services/security-api/src/modules/agent-control/device-control/`:
  base policy and per-group overrides (`device_control_policy`, forced RLS,
  `config:write`, audited), publish + reconcile, devices seen and blocks
  (read from `security_event`), exceptions (response actions of type
  `ALLOW_DEVICE_TEMPORARILY` and their commands), break glass.
- Console `/device-control`: policy editor, devices seen, recent blocks,
  exceptions (request, approve, revoke), break glass.

## 9. Testing

- Unit tests with `moduletest.Runtime` and a fake backend for the decision
  logic, persistence, expiry while "offline" (no runtime), re-apply at start
  and every fail-safe rule; per-OS parsers on fixtures (sysfs tree, ioreg and
  diskutil plists, SetupAPI ID strings); Windows registry writer against a
  test key under `HKCU` on the Windows CI runner.
- Local pilot e2e: the agent is built with the `devctlfixture` build tag and
  reads devices from a fixture directory (`SECURITYIQ_DEVCTL_FIXTURE`) — no
  real USB device. It proves block, a two-person exception, expiry and break
  glass through the same APIs the console uses. Release builds do not contain
  the fixture backend.
- **Not done:** no run on a real Windows, Linux or macOS machine with real
  USB devices. That is required before the coverage map may say more than
  "partial".
