import { Injectable, Logger } from '@nestjs/common';
import { Agent, fetch as undiciFetch } from 'undici';
import { randomUUID } from 'node:crypto';

export type SsoMethod =
  /** SecurityIQ obtains a session server-side; the browser lands logged in. */
  | 'session_handoff'
  /** The tool accepts a short-lived token in the URL. */
  | 'token_url'
  /** No safe automatic sign-in exists; the browser gets the plain URL. */
  | 'manual';

export interface DashboardTarget {
  key: string;
  name: string;
  url: string | null;
  /** True only when SecurityIQ can actually skip the login form. */
  autoLogin: boolean;
  method: SsoMethod;
  /** Why auto-login is or is not possible, in one line, for the UI. */
  detail: string;
}

/**
 * Single sign-on to the integrated tools' own consoles.
 *
 * ══════════════════════════════════════════════════════════════════════════════
 * WHY CREDENTIALS NEVER LEAVE THIS PROCESS
 *
 * The obvious implementation — put the tool credentials in NEXT_PUBLIC_* and
 * have the browser log in — publishes them. `NEXT_PUBLIC_*` values are compiled
 * into the JavaScript bundle served to every visitor, so the Wazuh, Greenbone
 * and AWX admin passwords would be readable in devtools by anyone who can load
 * the page. Credentials in a URL are worse again: they persist in browser
 * history, proxy logs, and the Referer header sent to third parties.
 *
 * So the credentials stay here, in the API process, read from the same
 * environment the connectors already use. SecurityIQ authenticates to the tool
 * server-side and hands the browser back only a short-lived session artefact.
 * Where a tool offers no safe way to do that, this says so and returns the
 * plain URL rather than inventing one.
 * ══════════════════════════════════════════════════════════════════════════════
 */
@Injectable()
export class DashboardSsoService {
  private readonly logger = new Logger('connectors:dashboard-sso');

  /**
   * Read straight from process.env rather than taking it as a constructor
   * parameter: Nest attempts to inject every parameter and a default value does
   * not exempt it, so an injectable with a `Record` parameter fails to resolve.
   */
  private get env(): Record<string, string | undefined> {
    return process.env;
  }
  private readonly velociraptorProxyTickets = new Map<
    string,
    number
  >();

  createVelociraptorProxyTicket(): string {
    const ticket = randomUUID();

    // Keep the Velociraptor proxy session alive for 30 minutes.
    this.velociraptorProxyTickets.set(
      ticket,
      Date.now() + 30 * 60_000,
    );

    return ticket;
  }

  validateVelociraptorProxyTicket(ticket: string): boolean {
    const expiresAt = this.velociraptorProxyTickets.get(ticket);

    if (!expiresAt) {
      return false;
    }

    if (Date.now() >= expiresAt) {
      this.velociraptorProxyTickets.delete(ticket);
      return false;
    }

    return true;
  }

  /**
   * Fetch used ONLY for the server-side sign-in handshake.
   *
   * ── WHY A SCOPED TLS EXCEPTION, AND WHY IT IS GUARDED ────────────────────
   * The local consoles present certificates issued to their container names
   * (CN=wazuh-dashboard, CN=wazuh-manager) while we reach them on `localhost`,
   * so the handshake fails hostname verification even with the correct CA
   * trusted. Supplying a CA does not fix a name mismatch.
   *
   * This is deliberately NOT the global NODE_TLS_REJECT_UNAUTHORIZED=0, which
   * would disable verification for every outbound request the API makes —
   * including the OpenZiti connector, whose default was hardened precisely to
   * stop that. The exception here is opt-in, refused in production, and applies
   * to these sign-in calls alone.
   *
   * For a real deployment, issue console certificates with the hostnames you
   * actually browse to; then this flag stays off and verification holds.
   */
  private ssoFetch(url: string, init: Record<string, unknown>): Promise<any> {
    const allowInsecure = this.env.DASHBOARD_SSO_ALLOW_INSECURE_TLS === 'true';
    const isProduction = this.env.NODE_ENV === 'production';

    if (allowInsecure && isProduction) {
      throw new Error(
        'DASHBOARD_SSO_ALLOW_INSECURE_TLS=true is refused when NODE_ENV=production. '
        + 'Issue console certificates matching the hostnames you browse to instead.',
      );
    }

    if (!allowInsecure || !url.startsWith('https://')) {
      return fetch(url, init as any);
    }

    const agent = new Agent({ connect: { rejectUnauthorized: false } });
    return undiciFetch(url, { ...(init as any), dispatcher: agent } as any);
  }

  /** Where each console lives. Configurable; falls back to the local compose ports. */
  private baseUrl(key: string): string | null {
    const e = this.env;
    switch (key) {
      case 'wazuh':
        // HTTP locally: see wazuh/config/wazuh_dashboard/opensearch_dashboards.yml —
        // TLS there means a certificate warning on every visit.
        return e.WAZUH_DASHBOARD_URL ?? 'http://localhost:5601';
      case 'gvm':
        // Plain HTTP on 9393, published by greenbone/compose.http.yaml. The TLS
        // listener on 9392 still exists, but it presents a self-signed
        // certificate and so opens with a browser warning — the one prompt
        // server-side sign-in cannot remove.
        return e.GVM_DASHBOARD_URL ?? 'http://localhost:9393';
      case 'awx':
        // The AWX API and its web UI are the same origin.
        return e.AWX_DASHBOARD_URL ?? e.AWX_API_URL ?? null;

      case 'velociraptor':
        return e.VELOCIRAPTOR_GUI_URL ?? 'https://localhost:18889';


      case 'netbird':
        return e.NETBIRD_DASHBOARD_URL ?? 'http://localhost:8082';
      case 'osquery':
        return e.FLEET_DASHBOARD_URL ?? e.FLEET_URL ?? 'https://localhost:8080';
      case 'openziti':
        return e.OPENZITI_CONSOLE_URL ?? 'https://localhost:1280/zac/dashboard';
      default:
        return null;
    }
  }

  /**
   * What SecurityIQ can offer for each console.
   *
   * Deliberately conservative: `autoLogin` is true only where a session can
   * genuinely be established. Claiming it and then presenting a login form is
   * worse than saying up front that credentials will be asked for.
   */
  targets(): DashboardTarget[] {
    const e = this.env;
    const t = (key: string, name: string, method: SsoMethod, ready: boolean, detail: string): DashboardTarget => ({
      key, name, url: this.baseUrl(key), autoLogin: ready && method !== 'manual', method, detail,
    });

    return [
      t('wazuh', 'Wazuh', 'session_handoff',
        !!(e.WAZUH_DASHBOARD_USER ?? e.WAZUH_INDEXER_USER ?? 'admin') && !!this.baseUrl('wazuh'),
        'SecurityIQ signs in to the dashboard server-side and forwards the session cookie.'),
      // Greenbone needs BOTH a cookie and a token: GSAD pairs GSAD_SID with a
      // token that the single-page app keeps in localStorage. The cookie alone
      // is answered "Token missing or bad". greenboneSession() below returns
      // both, and the browser is sent to a bootstrap page on GSA's own origin
      // that writes the token into the localStorage the app actually reads.
      t('gvm', 'Greenbone', 'session_handoff',
        !!e.GVM_USERNAME && !!e.GVM_PASSWORD,
        'SecurityIQ signs in server-side and hands over both the session cookie and the app token.'),
      t('awx', 'Ansible AWX', 'manual', false,
        'AWX has no redirect-based sign-in. Configure SAML or OIDC in AWX for true single sign-on.'),
      // Confirmed on the wire: an unauthenticated API call gets back
      // `WWW-Authenticate: Basic realm="Restricted"` and no session cookie.
      // That is real per-request HTTP Basic Auth, which only a browser's own
      // native credential dialog or an https://user:pass@host URL can satisfy
      // — and credentials in a URL are exactly what this service exists to
      // avoid (they persist in history and the Referer header).
      t(
        'velociraptor',
        'Velociraptor',
        'session_handoff',
        !!e.VELOCIRAPTOR_USERNAME &&
        !!e.VELOCIRAPTOR_PASSWORD &&
        !!this.baseUrl('velociraptor'),
        'SecurityIQ authenticates the Velociraptor console server-side.',
      ),
      t('netbird', 'NetBird', 'manual', false,
        'NetBird\'s console authenticates through its own identity provider.'),
      // Confirmed by inspecting the login response directly: POST
      // /api/v1/fleet/login returns a bearer token with no Set-Cookie header at
      // all. Fleet's web UI is a SPA that holds that token in browser storage,
      // architecturally the same shape as AWX — there is no session artefact a
      // redirect could hand over.
      t('osquery', 'Fleet (osquery)', 'manual', false,
        'Fleet issues a bearer token, not a cookie, so a redirect cannot carry it. '
        + 'Sign in with the account created via /api/v1/setup.'),
      t('openziti', 'OpenZiti', 'manual', false,
        'The ZAC console holds its own session; SecurityIQ does not broker it.'),
    ];
  }

  /**
   * Establish a session with one tool and return what the browser needs.
   *
   * Returns `null` for `cookie` whenever sign-in did not succeed — the caller
   * then sends the plain URL and the user sees the tool's own login form, which
   * is the correct degraded behaviour.
   */
  async authenticate(key: string): Promise<{
    url: string | null;
    cookie: string | null;
    cookieDomain: string | null;
    autoLogin: boolean;
    detail: string;
    proxyTicket?: string;
  }> {
    const url = this.baseUrl(key);
    if (!url) {
      return {
        url: null, cookie: null, cookieDomain: null, autoLogin: false,
        detail: `No dashboard URL is configured for '${key}'.`
      };
    }

    try {
      switch (key) {
        case 'gvm': return await this.greenboneSession(url);
        case 'wazuh': return await this.wazuhSession(url);
        case 'awx': return this.awxToken(url);
        case 'velociraptor': {
          const proxyTicket = this.createVelociraptorProxyTicket();

          return {
            url: `${this.env.SECURITYIQ_API_URL ?? 'http://localhost:8000'}/api/v1/integrations/velociraptor/proxy/app/index.html?org_id=root#/dashboard`,
            cookie: null,
            cookieDomain: null,
            autoLogin:
              !!this.env.VELOCIRAPTOR_USERNAME &&
              !!this.env.VELOCIRAPTOR_PASSWORD,
            detail:
              'Signed in to Velociraptor through the SecurityIQ server-side proxy.',
            proxyTicket,
          };
        }
        default:
          return {
            url, cookie: null, cookieDomain: null, autoLogin: false,
            detail: 'This console has no server-side sign-in path; its own login applies.'
          };
      }
    } catch (err: any) {
      // Never fail the click. A broken hand-off still opens the console.
      this.logger.warn(`SSO to ${key} failed: ${String(err?.message ?? err).slice(0, 160)}`);
      return {
        url, cookie: null, cookieDomain: null, autoLogin: false,
        detail: `Automatic sign-in failed (${String(err?.message ?? err).slice(0, 90)}). The console will ask for credentials.`
      };
    }
  }

  /**
   * Greenbone GSA sign-in.
   *
   * ── WHY THIS NEEDS TWO ARTEFACTS, NOT ONE ────────────────────────────────
   * GSAD authenticates on a GSAD_SID cookie AND a token. A request carrying
   * only the cookie is answered "Token missing or bad" — confirmed on the wire:
   * `GET /gmp?cmd=get_tasks` with just the cookie fails, and with
   * `&token=<token>` returns status="200" OK.
   *
   * The cookie is set on the response here. The token cannot be, because the
   * single-page app reads it from localStorage on GSA's own origin, which this
   * service cannot write to. So the browser is sent to /sso on that origin —
   * a bootstrap page served by the same nginx (see greenbone/nginx-http.conf)
   * that writes the token and redirects into the app.
   *
   * The token travels in the URL FRAGMENT, which is never sent to a server, so
   * it stays out of access logs; the bootstrap clears it from history before
   * the app loads. It is a short-lived session token, not a credential.
   */
  private async greenboneSession(url: string) {
    const user = this.env.GVM_USERNAME;
    const pass = this.env.GVM_PASSWORD;
    if (!user || !pass) {
      return {
        url, cookie: null, cookieDomain: null, autoLogin: false,
        detail: 'Set GVM_USERNAME and GVM_PASSWORD to enable automatic sign-in.'
      };
    }

    const base = url.replace(/\/$/, '');
    const res = await this.ssoFetch(`${base}/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ cmd: 'login', login: user, password: pass }).toString(),
      redirect: 'manual',
    });

    const setCookie = res.headers.get('set-cookie');
    const sid = setCookie?.match(/GSAD_SID=([^;]+)/)?.[1] ?? null;

    // A FAILED login still answers with `GSAD_SID=0` — a null session that a
    // naive cookie match would read as success, advertising an automatic
    // sign-in that then presents a login form.
    if (!res.ok || !sid || sid === '0') {
      return {
        url, cookie: null, cookieDomain: null, autoLogin: false,
        detail: `Greenbone rejected the credentials (HTTP ${res.status}). `
          + 'Check GVM_USERNAME and GVM_PASSWORD; its login form will appear.'
      };
    }

    const body = await res.text();
    const token = body.match(/<token>([^<]+)<\/token>/)?.[1] ?? null;
    // `duration` is the session length in seconds; the app compares the stored
    // sessionTimeout against now and treats anything in the past as logged out.
    const duration = Number(body.match(/<duration>(\d+)<\/duration>/)?.[1] ?? 900);

    if (!token) {
      return {
        url, cookie: `GSAD_SID=${sid}`, cookieDomain: new URL(url).hostname,
        autoLogin: false,
        detail: 'Greenbone issued a session but no token, so the app cannot be signed in. '
          + 'Its login form will appear.'
      };
    }

    const expiry = new Date(Date.now() + duration * 1000).toISOString();
    const fragment = new URLSearchParams({
      token, username: user, timeout: expiry,
    }).toString();

    return {
      url: `${base}/sso#${fragment}`,
      cookie: `GSAD_SID=${sid}`,
      cookieDomain: new URL(url).hostname,
      autoLogin: true,
      detail: 'Signed in to Greenbone server-side.',
    };
  }

  /**
   * Wazuh dashboard sign-in.
   *
   * The dashboard fronts OpenSearch, whose security plugin exposes
   * `/auth/login` and returns a `security_authentication` cookie.
   */
  private async wazuhSession(url: string) {
    const user = this.env.WAZUH_DASHBOARD_USER ?? this.env.WAZUH_INDEXER_USER ?? 'admin';
    const pass = this.env.WAZUH_DASHBOARD_PASSWORD ?? this.env.WAZUH_INDEXER_PASSWORD ?? 'admin';

    const res = await this.ssoFetch(`${url.replace(/\/$/, '')}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'osd-xsrf': 'true' },
      body: JSON.stringify({ username: user, password: pass }),
      redirect: 'manual',
      signal: AbortSignal.timeout(10_000),
    });

    const setCookie = res.headers.get('set-cookie');
    const auth = setCookie?.match(/security_authentication=([^;]+)/)?.[1] ?? null;

    return auth
      ? {
        url, cookie: `security_authentication=${auth}`, cookieDomain: new URL(url).hostname,
        autoLogin: true, detail: 'Signed in to the Wazuh dashboard server-side.'
      }
      : {
        url, cookie: null, cookieDomain: null, autoLogin: false,
        detail: `The Wazuh dashboard did not issue a session (HTTP ${res.status}). Its login form will appear.`
      };
  }

  /**
   * AWX.
   *
   * AWX accepts an OAuth2 bearer token, but a browser navigation cannot carry
   * an Authorization header — so this reports honestly rather than pretending.
   * Real single sign-on to AWX means configuring SAML or OIDC in AWX itself.
   */
  private awxToken(url: string) {
    return {
      url,
      cookie: null,
      cookieDomain: null,
      autoLogin: false,
      detail: this.env.AWX_TOKEN
        ? 'AWX accepts a bearer token for its API, but a browser navigation cannot send one. '
        + 'Configure SAML or OIDC in AWX for true single sign-on.'
        : 'Set AWX_TOKEN. Note that even then the web console requires its own sign-in.',
    };
  }
}
