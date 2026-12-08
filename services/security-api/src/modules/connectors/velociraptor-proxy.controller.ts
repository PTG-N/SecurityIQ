import {
    Controller,
    All,
    Req,
    Res,
    Param,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import { Public } from '../../common/auth/capabilities.guard';
import { DashboardSsoService } from './dashboard-sso.service';
import * as http from 'http';
import * as https from 'https';

@Controller('api/v1/integrations/velociraptor/proxy')
export class VelociraptorProxyController {
    constructor(private readonly sso: DashboardSsoService) { }

    @All('*')
    @Public()
    async proxy(
        @Req() req: Request,
        @Res() res: Response,
        @Param() params: Record<string, string>,
    ) {
        /*
         * ---------------------------------------------------------
         * 1. Validate SecurityIQ proxy ticket
         * ---------------------------------------------------------
         */
        const ticket =
            req.cookies?.securityiq_vr_proxy;
        console.log(
            '[Velociraptor Proxy] Cookie names:',
            Object.keys(req.cookies ?? {}),
        );

        console.log(
            '[Velociraptor Proxy] Proxy ticket present:',
            !!ticket,
        );

        if (
            !ticket ||
            !this.sso.validateVelociraptorProxyTicket(ticket)
        ) {
            console.warn(
                '[Velociraptor Proxy] Invalid or missing proxy ticket',
            );

            return res.status(401).json({
                message:
                    'Velociraptor proxy authentication required',
            });
        }

        /*
         * ---------------------------------------------------------
         * 2. Velociraptor configuration
         * ---------------------------------------------------------
         */
        const target =
            process.env.VELOCIRAPTOR_GUI_URL;

        const username =
            process.env.VELOCIRAPTOR_USERNAME;

        const password =
            process.env.VELOCIRAPTOR_PASSWORD;

        if (!target) {
            return res.status(503).json({
                type:
                    'https://securityiq/errors/velociraptor-not-configured',
                title:
                    'Velociraptor GUI is not configured',
                status: 503,
            });
        }

        if (!username || !password) {
            return res.status(503).json({
                type:
                    'https://securityiq/errors/velociraptor-credentials-missing',
                title:
                    'Velociraptor credentials are not configured',
                status: 503,
            });
        }

        /*
         * ---------------------------------------------------------
         * 3. Build upstream URL
         * ---------------------------------------------------------
         *
         * Example:
         *
         * SecurityIQ:
         * /api/v1/integrations/velociraptor/proxy/app/index.html
         *
         * becomes:
         *
         * https://localhost:18889/app/index.html
         */
        const path =
            params?.['0']
                ? `/${params['0']}`
                : '/';

        const upstream =
            new URL(
                path,
                target.endsWith('/')
                    ? target
                    : `${target}/`,
            );

        /*
         * Preserve query parameters.
         */
        if (req.originalUrl.includes('?')) {
            upstream.search =
                req.originalUrl.substring(
                    req.originalUrl.indexOf('?'),
                );
        }

        /*
         * ---------------------------------------------------------
         * 4. Basic Authentication
         * ---------------------------------------------------------
         */
        const auth =
            Buffer
                .from(
                    `${username}:${password}`,
                    'utf8',
                )
                .toString('base64');

        /*
         * ---------------------------------------------------------
         * 5. Select HTTP/HTTPS client
         * ---------------------------------------------------------
         */
        const client =
            upstream.protocol === 'https:'
                ? https
                : http;

        /*
         * ---------------------------------------------------------
         * 6. Forward request headers
         * ---------------------------------------------------------
         */
        const requestHeaders:
            Record<string, string | string[]> = {};

        for (const [key, value] of Object.entries(req.headers)) {
            if (
                value &&
                ![
                    'host',
                    'authorization',
                    'content-length',
                    'origin',
                    'referer',
                ].includes(key.toLowerCase())
            ) {
                requestHeaders[key] = value;
            }
        }
        /*
         * SecurityIQ supplies the upstream Authorization header.
         */
        requestHeaders.authorization =
            `Basic ${auth}`;

        requestHeaders.host =
            upstream.host;

        requestHeaders.origin =
            `${upstream.protocol}//${upstream.host}`;

        if (req.headers.referer) {
            requestHeaders.referer =
                `${upstream.protocol}//${upstream.host}/app/index.html`;
        }
        requestHeaders.origin =
            `${upstream.protocol}//${upstream.host}`;

        if (req.headers.referer) {
            requestHeaders.referer =
                `${upstream.protocol}//${upstream.host}/app/index.html`;
        }
        console.log('[Velociraptor Proxy] Sending upstream headers:', {
            host: requestHeaders.host,
            authorizationPresent: !!requestHeaders.authorization,
            origin: requestHeaders.origin,
            referer: requestHeaders.referer,
            cookiePresent: !!requestHeaders.cookie,
            userAgent: requestHeaders['user-agent'],
        });

        /*
         * ---------------------------------------------------------
         * 7. Create upstream request
         * ---------------------------------------------------------
         */
        const upstreamRequest =
            client.request(
                {
                    protocol:
                        upstream.protocol,

                    hostname:
                        upstream.hostname,

                    port:
                        upstream.port,

                    path:
                        `${upstream.pathname}${upstream.search}`,

                    method:
                        req.method,

                    headers:
                        requestHeaders,

                    /*
                     * Velociraptor uses a local/self-signed
                     * HTTPS certificate in development.
                     */
                    rejectUnauthorized:
                        false,
                },
                (upstreamResponse) => {
                    console.log(
                        '[Velociraptor Proxy] Upstream response:',
                        upstreamResponse.statusCode,
                        'Location:',
                        upstreamResponse.headers.location,
                        'WWW-Authenticate:',
                        upstreamResponse.headers[
                        'www-authenticate'
                        ],
                    );

                    /*
                     * -------------------------------------------------
                     * Rewrite redirects
                     * -------------------------------------------------
                     *
                     * Velociraptor:
                     *
                     *   Location: /app/index.html
                     *
                     * Browser must receive:
                     *
                     *   Location:
                     *   /api/v1/integrations/velociraptor/proxy/app/index.html
                     */
                    let location =
                        upstreamResponse.headers.location;

                    if (
                        location &&
                        location.startsWith('/')
                    ) {
                        location =
                            `/api/v1/integrations/velociraptor/proxy${location}`;

                        console.log(
                            '[Velociraptor Proxy] Rewritten Location:',
                            location,
                        );
                    }

                    /*
                     * Copy upstream response headers.
                     */
                    for (
                        const [key, value]
                        of Object.entries(
                            upstreamResponse.headers,
                        )
                    ) {
                        if (
                            key.toLowerCase() ===
                            'content-length'
                        ) {
                            continue;
                        }

                        if (
                            key.toLowerCase() ===
                            'location'
                        ) {
                            continue;
                        }

                        if (value !== undefined) {
                            res.setHeader(
                                key,
                                value,
                            );
                        }
                    }

                    /*
                     * Set rewritten Location.
                     */
                    if (location) {
                        res.setHeader(
                            'Location',
                            location,
                        );
                    }

                    /*
                     * Forward status code.
                     */
                    /*
 * -------------------------------------------------
 * Handle HTML responses
 * -------------------------------------------------
 */
                    const contentType =
                        upstreamResponse.headers['content-type'];

                    if (
                        contentType &&
                        contentType.includes('text/html')
                    ) {
                        const chunks: Buffer[] = [];

                        upstreamResponse.on(
                            'data',
                            (chunk: Buffer) => {
                                chunks.push(
                                    Buffer.from(chunk),
                                );
                            },
                        );

                        upstreamResponse.on(
                            'end',
                            () => {
                                let html =
                                    Buffer
                                        .concat(chunks)
                                        .toString('utf8');

                                const proxyPrefix =
                                    '/api/v1/integrations/velociraptor/proxy';

                                /*
                                 * Rewrite Velociraptor absolute /app/
                                 * URLs so the browser stays inside
                                 * the SecurityIQ proxy.
                                 */
                                html = html.replace(
                                    /(["'])\/app\//g,
                                    `$1${proxyPrefix}/app/`,
                                );

                                res.removeHeader(
                                    'content-length',
                                );

                                res.setHeader(
                                    'content-type',
                                    contentType,
                                );

                                res.status(
                                    upstreamResponse.statusCode ??
                                    502,
                                );

                                res.send(html);
                            },
                        );

                        return;
                    }

                    /*
                     * -------------------------------------------------
                     * Stream non-HTML responses directly
                     * -------------------------------------------------
                     */
                    res.status(
                        upstreamResponse.statusCode ??
                        502,
                    );

                    upstreamResponse.pipe(res);
                },
            );

        /*
         * ---------------------------------------------------------
         * 8. Handle upstream connection errors
         * ---------------------------------------------------------
         */
        upstreamRequest.on(
            'error',
            (error) => {
                console.error(
                    '[Velociraptor Proxy] Upstream request error:',
                    error,
                );

                if (!res.headersSent) {
                    res.status(502).json({
                        type:
                            'https://securityiq/errors/velociraptor-proxy',
                        title:
                            'Velociraptor proxy failed',
                        status: 502,
                    });
                }
            },
        );

        /*
         * ---------------------------------------------------------
         * 9. Log request
         * ---------------------------------------------------------
         */
        console.log(
            '[Velociraptor Proxy]',
            req.method,
            req.originalUrl,
            '->',
            upstream.toString(),
            'ticket:',
            true,
            'credentials:',
            true,
        );

        /*
         * ---------------------------------------------------------
         * 10. Forward request body
         * ---------------------------------------------------------
         */
        req.pipe(upstreamRequest);
    }
}