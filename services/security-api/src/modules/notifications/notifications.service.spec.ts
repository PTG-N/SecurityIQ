import { NotificationsService } from './notifications.service';
import { OutboxEvent } from '../../entities/outbox-event.entity';

type Handler = (event: OutboxEvent) => Promise<void>;

/** Stands in for OutboxService.subscribe — captures the handler so tests can
 *  drive it directly, the way OutboxService.relay() would. */
function fakeOutbox() {
  let handler: Handler | null = null;
  return {
    outbox: { subscribe: (_type: string, h: Handler) => { handler = h; } } as any,
    fire: (event: OutboxEvent) => handler!(event),
  };
}

function event(payload: Record<string, unknown>, attempts = 0): OutboxEvent {
  return {
    id: '1', tenantId: 't', aggregate: 'risk_case', aggregateId: 'RISK-1',
    eventType: 'risk.assessed', payload, publishedAt: null, attempts,
    lastError: null, createdAt: new Date(),
  } as OutboxEvent;
}

const ENV_KEYS = [
  'NOTIFY_WEBHOOK_URL', 'NOTIFY_DIGEST_WEBHOOK_URL',
  'NOTIFY_PAGE_PRIORITIES', 'NOTIFY_MAX_ATTEMPTS',
];

describe('NotificationsService — severity routes to the right channel', () => {
  const originalEnv: Record<string, string | undefined> = {};
  let fetchMock: jest.Mock;

  beforeEach(() => {
    for (const k of ENV_KEYS) originalEnv[k] = process.env[k];
    fetchMock = jest.fn().mockResolvedValue({ ok: true });
    (global as any).fetch = fetchMock;
  });

  afterEach(() => {
    for (const k of ENV_KEYS) {
      if (originalEnv[k] === undefined) delete process.env[k];
      else process.env[k] = originalEnv[k];
    }
  });

  it('pages immediately when a P1 case opens', async () => {
    process.env.NOTIFY_WEBHOOK_URL = 'https://hooks.example/page';
    const { outbox, fire } = fakeOutbox();
    new NotificationsService(outbox).onModuleInit();

    await fire(event({
      caseKey: 'RISK-1', deviceId: 'DEV-1', residual: 88, priority: 'P1',
      previousPriority: null, opened: true,
    }));

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const body = JSON.parse(fetchMock.mock.calls[0][1].body);
    expect(body.text).toContain('P1');
    expect(body.text).toContain('opened');
    expect(body.text).toContain('RISK-1');
  });

  it('does NOT re-page a stable, already-open P1 on reassessment', async () => {
    process.env.NOTIFY_WEBHOOK_URL = 'https://hooks.example/page';
    const { outbox, fire } = fakeOutbox();
    new NotificationsService(outbox).onModuleInit();

    await fire(event({
      caseKey: 'RISK-1', deviceId: 'DEV-1', residual: 91, priority: 'P1',
      previousPriority: 'P1', opened: false,
    }));

    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('pages on escalation into a page-worthy priority', async () => {
    process.env.NOTIFY_WEBHOOK_URL = 'https://hooks.example/page';
    const { outbox, fire } = fakeOutbox();
    new NotificationsService(outbox).onModuleInit();

    await fire(event({
      caseKey: 'RISK-1', deviceId: 'DEV-1', residual: 95, priority: 'P1',
      previousPriority: 'P3', opened: false,
    }));

    const body = JSON.parse(fetchMock.mock.calls[0][1].body);
    expect(body.text).toContain('P3 → P1');
  });

  it('never pages P3/P4 — those batch into the digest instead', async () => {
    process.env.NOTIFY_WEBHOOK_URL = 'https://hooks.example/page';
    const { outbox, fire } = fakeOutbox();
    const svc = new NotificationsService(outbox);
    svc.onModuleInit();

    await fire(event({
      caseKey: 'RISK-2', deviceId: 'DEV-2', residual: 40, priority: 'P3',
      previousPriority: null, opened: true,
    }));
    expect(fetchMock).not.toHaveBeenCalled();

    await svc.flushDigest();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const body = JSON.parse(fetchMock.mock.calls[0][1].body);
    expect(body.text).toContain('P3');
    expect(body.text).toContain('RISK-2');
    expect(body.text).toContain('1 case(s)');
  });

  it('flushing an empty digest sends nothing', async () => {
    const { outbox } = fakeOutbox();
    const svc = new NotificationsService(outbox);
    svc.onModuleInit();

    await svc.flushDigest();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('is a silent no-op when no webhook is configured — does not fall through to the digest', async () => {
    delete process.env.NOTIFY_WEBHOOK_URL;
    const { outbox, fire } = fakeOutbox();
    const svc = new NotificationsService(outbox);
    svc.onModuleInit();

    await fire(event({
      caseKey: 'RISK-1', deviceId: 'DEV-1', residual: 88, priority: 'P1',
      previousPriority: null, opened: true,
    }));
    expect(fetchMock).not.toHaveBeenCalled();

    await svc.flushDigest(); // P1 must not have leaked into the P3/P4 digest buffer
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('retries on failure by rethrowing, so OutboxService.relay() retries it', async () => {
    process.env.NOTIFY_WEBHOOK_URL = 'https://hooks.example/page';
    fetchMock.mockResolvedValue({ ok: false, status: 500 });
    const { outbox, fire } = fakeOutbox();
    new NotificationsService(outbox).onModuleInit();

    await expect(fire(event({
      caseKey: 'RISK-1', deviceId: 'DEV-1', residual: 88, priority: 'P1',
      previousPriority: null, opened: true,
    }, /* attempts */ 1))).rejects.toThrow();
  });

  it('gives up after NOTIFY_MAX_ATTEMPTS instead of retrying forever', async () => {
    process.env.NOTIFY_WEBHOOK_URL = 'https://hooks.example/page';
    process.env.NOTIFY_MAX_ATTEMPTS = '3';
    fetchMock.mockResolvedValue({ ok: false, status: 500 });
    const { outbox, fire } = fakeOutbox();
    new NotificationsService(outbox).onModuleInit();

    await expect(fire(event({
      caseKey: 'RISK-1', deviceId: 'DEV-1', residual: 88, priority: 'P1',
      previousPriority: null, opened: true,
    }, /* attempts */ 3))).resolves.toBeUndefined();
  });

  it('respects a custom NOTIFY_PAGE_PRIORITIES, e.g. P1 only', async () => {
    process.env.NOTIFY_WEBHOOK_URL = 'https://hooks.example/page';
    process.env.NOTIFY_PAGE_PRIORITIES = 'P1';
    const { outbox, fire } = fakeOutbox();
    const svc = new NotificationsService(outbox);
    svc.onModuleInit();

    await fire(event({
      caseKey: 'RISK-3', deviceId: 'DEV-3', residual: 80, priority: 'P2',
      previousPriority: null, opened: true,
    }));
    expect(fetchMock).not.toHaveBeenCalled(); // P2 no longer pages under this config

    await svc.flushDigest(); // falls through to the digest instead
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(JSON.parse(fetchMock.mock.calls[0][1].body).text).toContain('RISK-3');
  });
});
