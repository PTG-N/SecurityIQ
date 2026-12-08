import {
    credentials,
    Metadata,
    Client,
    ClientReadableStream,
} from '@grpc/grpc-js';
import * as protoLoader from '@grpc/proto-loader';
import * as path from 'path';

type ProtoPackage = {
    API: new (
        address: string,
        creds: ReturnType<typeof credentials.createSsl>,
        options?: Record<string, unknown>,
    ) => Client & Record<string, any>;
};

export interface VelociraptorGrpcOptions {
    host: string;
    port: number;
    caCertificate: Buffer;
    clientCertificate: Buffer;
    clientKey: Buffer;
}

export class VelociraptorGrpcClient {
    private readonly client: Client & Record<string, any>;

    constructor(options: VelociraptorGrpcOptions) {
        const vendorRoot = path.resolve(
            process.cwd(),
            'vendor',
            'velociraptor',
        );

        const protoPath = path.join(
            vendorRoot,
            'api',
            'proto',
            'api.proto',
        );

        const packageDefinition = protoLoader.loadSync(protoPath, {
            includeDirs: [
                vendorRoot,
                path.join(vendorRoot, 'api', 'proto'),
                path.join(vendorRoot, 'actions', 'proto'),
                path.join(vendorRoot, 'artifacts', 'proto'),
                path.join(vendorRoot, 'flows', 'proto'),
                path.join(vendorRoot, 'third_party', 'googleapis'),
            ],
            keepCase: true,
            longs: String,
            enums: String,
            defaults: true,
            oneofs: true,
        });

        const loaded = this.loadPackage(packageDefinition);

        const serverAddress = `${options.host}:${options.port}`;

        const sslCredentials = credentials.createSsl(
            options.caCertificate,
            options.clientKey,
            options.clientCertificate,

        );

        this.client = new loaded.API(
            serverAddress,
            sslCredentials,
        );
    }

    private loadPackage(
        packageDefinition: protoLoader.PackageDefinition,
    ): ProtoPackage {
        const grpcObject =
            require('@grpc/grpc-js').loadPackageDefinition(
                packageDefinition,
            ) as Record<string, any>;

        return grpcObject.proto as ProtoPackage;
    }

    async query(
        vql: string,
        metadata?: Record<string, string>,
    ): Promise<Record<string, unknown>[]> {
        const request = {
            Query: [
                {
                    VQL: vql,
                },
            ],
            max_row: 1000,
            max_wait: 10,
        };

        const grpcMetadata = new Metadata();

        if (metadata) {
            for (const [key, value] of Object.entries(metadata)) {
                grpcMetadata.set(key, value);
            }
        }

        return new Promise((resolve, reject) => {
            const rows: Record<string, unknown>[] = [];

            const stream = this.client.Query(
                request,
                grpcMetadata,
            ) as ClientReadableStream<any>;

            stream.on('data', (response: any) => {
                if (!response) {
                    return;
                }

                const payload =
                    response.Response ??
                    response.response;

                if (!payload) {
                    return;
                }

                try {
                    let text: string;

                    if (Buffer.isBuffer(payload)) {
                        text = payload.toString('utf8');
                    } else {
                        text = String(payload);
                    }

                    let parsed: any;

                    try {
                        parsed = JSON.parse(text);
                    } catch {
                        parsed = JSON.parse(
                            Buffer.from(text, 'base64').toString('utf8'),
                        );
                    }

                    if (Array.isArray(parsed)) {
                        rows.push(...parsed);
                    } else if (
                        parsed &&
                        typeof parsed === 'object'
                    ) {
                        rows.push(parsed);
                    }
                } catch {
                    // Ignore non-JSON response frames.
                }
            });

            stream.on('error', (error: Error) => {
                reject(error);
            });

            stream.on('end', () => {
                resolve(rows);
            });
        });
    }

    async healthCheck(): Promise<unknown> {
        return new Promise((resolve, reject) => {
            const request = {
                version: '',
            };

            this.client.Check(
                request,
                new Metadata(),
                (
                    error: Error | null,
                    response: unknown,
                ) => {
                    if (error) {
                        reject(error);
                        return;
                    }

                    resolve(response);
                },
            );
        });
    }
}