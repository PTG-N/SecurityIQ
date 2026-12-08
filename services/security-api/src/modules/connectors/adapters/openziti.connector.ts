import { Agent, fetch as undiciFetch } from 'undici';
import { BaseConnector, CanonicalObservation, ConnectorMetadata } from '../connector';

export class OpenzitiConnector extends BaseConnector {
    private session: { token: string; obtainedAt: number } | null = null;
    private readonly sessionTtlMs = 25 * 60 * 1000;
    private readonly httpAgent: Agent;

    /**
     * Decide whether to verify the controller's TLS certificate.
     *
     * ── TLS VERIFICATION IS ON UNLESS EXPLICITLY DISABLED ────────────────────
     * The original expression treated an UNSET OPENZITI_ALLOW_INSECURE_TLS as
     * permission to disable verification, so the connector shipped with
     * rejectUnauthorized:false by default — including in production. It also
     * read as a double negative: you had to set "allow insecure = false" to
     * become secure.
     *
     * This connector sends an admin username and password to the OpenZiti Edge
     * Management API. Without certificate verification anyone on that network
     * path can present their own certificate and capture those credentials,
     * which hands over the ZTNA control plane.
     *
     * Opting out is now explicit and is REFUSED in production — the same guard
     * AUTH_MODE=dev already uses elsewhere in this codebase. For a self-hosted
     * controller with a private CA, supply the CA through OPENZITI_CA_CERT
     * rather than turning verification off.
     *
     * Extracted as a static so the policy is testable without constructing an
     * HTTP agent and reaching into undici's internals.
     */
    static resolveTlsPolicy(
        config: Record<string, string | undefined>,
    ): { rejectUnauthorized: boolean; ca?: string } {
        const requestedInsecure = config.OPENZITI_ALLOW_INSECURE_TLS === 'true';
        const isProduction = config.NODE_ENV === 'production';

        if (requestedInsecure && isProduction) {
            throw new Error(
                'OPENZITI_ALLOW_INSECURE_TLS=true is refused when NODE_ENV=production. '
                + 'Supply the controller CA through OPENZITI_CA_CERT instead of disabling '
                + 'certificate verification.',
            );
        }

        return {
            rejectUnauthorized: !requestedInsecure,
            ...(config.OPENZITI_CA_CERT ? { ca: config.OPENZITI_CA_CERT } : {}),
        };
    }

    constructor(config: Record<string, string | undefined>) {
        super(config);
        // Throws when an insecure opt-out is attempted in production.
        this.httpAgent = new Agent({ connect: OpenzitiConnector.resolveTlsPolicy(this.config) });
    }

    metadata(): ConnectorMetadata {
        return {
            key: 'openziti',
            name: 'OpenZiti ZTNA',
            purpose: 'Zero Trust Network Access — identities, services, edge routers, and policies. Open-source ZPA replacement, app-embedded model.',
            pattern: 'rest_api',
            authMethod: 'Edge Management API session: username/password exchanged for a zt-session token',
            permissions: 'Read-only: identities, services, service-policies, edge-router-policies, posture-checks.',
            dataClassification: 'confidential',
            dataResidency: this.config.OPENZITI_REGION ?? 'self-hosted',
            owner: 'Network Security',
            dimensions: ['D2', 'D4'],
            networkRequirements: ['SecurityIQ → OpenZiti Controller: TCP 443 (edge management API)'],
        };
    }

    protected requiredConfig(): string[] {
        return ['OPENZITI_API_URL', 'OPENZITI_USERNAME', 'OPENZITI_PASSWORD'];
    }

    /** Bypasses BaseConnector.fetchJson's global fetch — that path can't
     *  see the npm undici package's dispatcher. Use undici's own fetch
     *  directly so the configured agent is actually honoured. */
    private async fetchJsonInsecure(url: string, init: RequestInit = {}): Promise<any> {
        const res = await undiciFetch(url, { ...init, dispatcher: this.httpAgent } as any);
        if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
        return res.json();
    }

    private async getSession(): Promise<string> {
        const fresh = this.session && (Date.now() - this.session.obtainedAt) < this.sessionTtlMs;
        if (fresh) return this.session!.token;

        const resp = await this.fetchJsonInsecure(
            `${this.config.OPENZITI_API_URL}/edge/management/v1/authenticate?method=password`,
            {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    username: this.config.OPENZITI_USERNAME,
                    password: this.config.OPENZITI_PASSWORD,
                }),
            },
        );

        const token = resp?.data?.token;
        if (!token) throw new Error('OpenZiti authenticate() returned no session token');
        this.session = { token, obtainedAt: Date.now() };
        return token;
    }

    private async authedGet(path: string) {
        const token = await this.getSession();
        try {
            return await this.fetchJsonInsecure(`${this.config.OPENZITI_API_URL}${path}`, {
                headers: { 'zt-session': token },
            });
        } catch (err: any) {
            if (err?.message?.startsWith('401')) {
                this.session = null;
                const retryToken = await this.getSession();
                return this.fetchJsonInsecure(`${this.config.OPENZITI_API_URL}${path}`, {
                    headers: { 'zt-session': retryToken },
                });
            }
            throw err;
        }
    }

    private async getAllIdentities(): Promise<any[]> {
        const limit = 50;
        let offset = 0;
        let total = Infinity;
        const all: any[] = [];

        while (offset < total) {
            const resp = await this.authedGet(`/edge/management/v1/identities?limit=${limit}&offset=${offset}`);
            const items = resp?.data ?? [];
            all.push(...items);
            total = resp?.meta?.pagination?.totalCount ?? all.length;
            offset += limit;
            if (items.length === 0) break;
        }

        return all;
    }

    protected async probe(): Promise<string> {
        const resp = await this.authedGet('/edge/management/v1/identities?limit=1');
        const count = resp?.meta?.pagination?.totalCount ?? resp?.data?.length ?? 0;
        return `Reachable; ${count} identit${count === 1 ? 'y' : 'ies'}`;
    }

    async getServices() { return this.authedGet('/edge/management/v1/services'); }
    async getServicePolicies() { return this.authedGet('/edge/management/v1/service-policies'); }
    async getEdgeRouterPolicies() { return this.authedGet('/edge/management/v1/edge-router-policies'); }
    async getPostureChecks() { return this.authedGet('/edge/management/v1/posture-checks'); }

    async collect(since: Date): Promise<CanonicalObservation[]> {
        if (!this.isConfigured()) return [];

        const identities = await this.getAllIdentities();
        const observations: CanonicalObservation[] = [];

        for (const identity of identities) {
            const updatedAt = identity.updatedAt
                ? new Date(identity.updatedAt)
                : identity.createdAt
                ? new Date(identity.createdAt)
                : null;
            if (updatedAt && updatedAt < since) continue;

            observations.push({
                deviceKey: `OPENZITI-${identity.id}`,
                hostname: identity.name,
                platform: identity.envInfo?.os ?? undefined,
                observedAt: updatedAt ?? new Date(),
                sourceSystem: 'openziti',
                authority: 'authoritative',
                tables: {
                    ztna_identities: [{
                        identity_id: identity.id,
                        name: identity.name,
                        type: identity.typeId ?? null,
                        has_api_session: identity.hasApiSession ?? false,
                        has_edge_router_connection: identity.hasEdgeRouterConnection ?? false,
                        app_data: identity.appData ?? null,
                        role_attributes: identity.roleAttributes ?? [],
                        enrollment: identity.enrollment ?? null,
                    }],
                },
            });
        }

        return observations;
    }
}