import * as net from 'net';
import { BaseConnector, CanonicalObservation, ConnectorMetadata } from '../connector';

/**
 * ClamAV connector — open-source malware scanning.
 *
 * ══════════════════════════════════════════════════════════════════════════════
 * WHAT THIS IS, STATED BEFORE ANYTHING ELSE
 *
 * ClamAV is a SIGNATURE-BASED scanner. It compares files against a database of
 * known-malware signatures. It is NOT a next-generation endpoint prevention
 * product, it has no behavioural model, no ML classifier and no pre-execution
 * verdict, and it must never be presented as equivalent to CrowdStrike Falcon
 * Prevent. Every surface that displays a ClamAV verdict is required to label it
 * "Open-source malware prevention (signature-based)".
 * ══════════════════════════════════════════════════════════════════════════════
 *
 * ── WHERE THE SCAN ACTUALLY HAPPENS ──────────────────────────────────────────
 * There are two distinct paths and conflating them is the easiest way to
 * overstate this capability:
 *
 *   1. ON THE ENDPOINT. ClamAV runs on the endpoint and Wazuh collects its log
 *      output as alerts. SecurityIQ ingests those through the Wazuh connector.
 *      This is the path that scans the estate. SecurityIQ does not perform it.
 *
 *   2. ON THIS SERVER. `scanBuffer()` sends bytes SecurityIQ already holds — a
 *      file retrieved by a Velociraptor collection, for instance — to a clamd
 *      instance for a verdict. This scans EVIDENCE, not endpoints.
 *
 * This adapter implements (2) and reports health for it. It does not and cannot
 * reach out and scan a remote endpoint's disk.
 *
 * ── TRANSPORT ────────────────────────────────────────────────────────────────
 * clamd speaks its own line protocol over TCP, not HTTP, so `fetchJson` from
 * the base class is unusable here and a raw socket is the correct mechanism.
 */
export class ClamavConnector extends BaseConnector {
  metadata(): ConnectorMetadata {
    return {
      key: 'clamav',
      name: 'ClamAV (signature-based malware scanning)',
      purpose:
        'Signature-based malware verdicts for files SecurityIQ holds as evidence, and health for the '
        + 'estate-wide ClamAV deployment whose results arrive via Wazuh.',
      pattern: 'agent_sensor',
      authMethod: 'None — clamd is reached on a trusted network path, not authenticated',
      permissions: 'Submit byte streams for a verdict. No filesystem access beyond what is submitted.',
      dataClassification: 'restricted',
      dataResidency: this.config.CLAMAV_REGION ?? 'on-premise',
      owner: 'Endpoint Security',
      dimensions: ['D2'],
      networkRequirements: ['SecurityIQ → clamd: TCP 3310'],
    };
  }

  protected requiredConfig(): string[] {
    return ['CLAMAV_HOST'];
  }

  private get host(): string { return this.config.CLAMAV_HOST as string; }
  private get port(): number { return Number(this.config.CLAMAV_PORT ?? 3310); }

  protected async probe(): Promise<string> {
    const pong = await this.command('PING');
    if (pong.trim() !== 'PONG') throw new Error(`clamd answered '${pong.trim()}' to PING`);
    const version = (await this.command('VERSION')).trim();
    return `clamd reachable — ${version}`;
  }

  /** ClamAV contributes verdicts on demand, never a scheduled observation feed. */
  async collect(_since: Date): Promise<CanonicalObservation[]> {
    return [];
  }

  /** clamd version string, or null when unreachable. */
  async version(): Promise<string | null> {
    if (!this.isConfigured()) return null;
    try {
      return (await this.command('VERSION')).trim();
    } catch {
      return null;
    }
  }

  /**
   * Scan a byte buffer via clamd INSTREAM.
   *
   * Verdicts are the closed set the malware model uses. `error` is distinct
   * from `clean`: a scanner that could not run has not established that a file
   * is safe, and returning `clean` on failure would be a lie with consequences.
   */
  async scanBuffer(
    buffer: Buffer,
    maxBytes = Number(this.config.CLAMAV_MAX_SCAN_BYTES ?? 26_214_400),
  ): Promise<{ verdict: 'clean' | 'infected' | 'error'; malwareName: string | null; detail: string }> {
    if (!this.isConfigured()) {
      return { verdict: 'error', malwareName: null,
        detail: 'ClamAV is not configured. Set CLAMAV_HOST.' };
    }
    if (buffer.length > maxBytes) {
      return { verdict: 'error', malwareName: null,
        detail: `File is ${buffer.length} bytes, above the ${maxBytes}-byte scan ceiling. Not scanned — this is NOT a clean verdict.` };
    }

    try {
      const response = await this.instream(buffer);
      const line = response.trim();

      if (/\bOK$/.test(line)) {
        return { verdict: 'clean', malwareName: null, detail: line };
      }
      const found = line.match(/^stream:\s*(.+?)\s+FOUND$/);
      if (found) {
        return { verdict: 'infected', malwareName: found[1], detail: line };
      }
      return { verdict: 'error', malwareName: null,
        detail: `Unrecognised clamd response: ${line.slice(0, 200)}` };
    } catch (err: any) {
      return { verdict: 'error', malwareName: null,
        detail: `Scan failed: ${String(err?.message ?? err).slice(0, 200)}` };
    }
  }

  // ── clamd wire protocol ────────────────────────────────────────────────────

  /** Send a simple `z`-terminated command and read the reply. */
  private command(cmd: string, timeoutMs = 8_000): Promise<string> {
    return new Promise((resolve, reject) => {
      const socket = net.createConnection({ host: this.host, port: this.port });
      const chunks: Buffer[] = [];
      const fail = (err: Error) => { socket.destroy(); reject(err); };

      socket.setTimeout(timeoutMs, () => fail(new Error(`clamd timed out after ${timeoutMs}ms`)));
      socket.on('error', fail);
      socket.on('connect', () => socket.write(`z${cmd}\0`));
      socket.on('data', (d) => chunks.push(d));
      socket.on('close', () => resolve(Buffer.concat(chunks).toString('utf8').replace(/\0/g, '')));
    });
  }

  /**
   * INSTREAM: a sequence of length-prefixed chunks, terminated by a zero length.
   *
   * Chunks are capped at clamd's StreamMaxLength-friendly 64 KiB rather than
   * written in one go, because clamd closes the connection on an oversized
   * chunk and the resulting error looks nothing like the real cause.
   */
  private instream(buffer: Buffer, timeoutMs = 60_000): Promise<string> {
    return new Promise((resolve, reject) => {
      const socket = net.createConnection({ host: this.host, port: this.port });
      const chunks: Buffer[] = [];
      const fail = (err: Error) => { socket.destroy(); reject(err); };

      socket.setTimeout(timeoutMs, () => fail(new Error(`clamd timed out after ${timeoutMs}ms`)));
      socket.on('error', fail);
      socket.on('data', (d) => chunks.push(d));
      socket.on('close', () => resolve(Buffer.concat(chunks).toString('utf8').replace(/\0/g, '')));

      socket.on('connect', () => {
        socket.write('zINSTREAM\0');
        const CHUNK = 65_536;
        for (let offset = 0; offset < buffer.length; offset += CHUNK) {
          const slice = buffer.subarray(offset, Math.min(offset + CHUNK, buffer.length));
          const size = Buffer.alloc(4);
          size.writeUInt32BE(slice.length, 0);
          socket.write(size);
          socket.write(slice);
        }
        socket.write(Buffer.from([0, 0, 0, 0]));
      });
    });
  }
}
