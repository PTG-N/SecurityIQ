import { guardHealth, measurements, shapeDetection, validateRansomguardPolicy } from './ransomware-wire';

describe('ransomguard policy (mirror of the agent checks)', () => {
  it('accepts the documented keys and refuses out-of-range values', () => {
    expect(validateRansomguardPolicy({ enabled: true, mode: 'protect', window: '10s', min_files: 10, entropy_threshold: 7.2, max_samples_per_tree: 32,
      shadow_copy: true, quarantine_binary: true, isolate: 'recommend', allow_processes: ['C:\\Program Files\\Backup\\b.exe'], linux_watch_roots: ['/home'] })).toEqual([]);
    for (const bad of [{ mode: 'kill' }, { window: '1s' }, { window: '3m' }, { min_files: 2 }, { entropy_threshold: 8.5 }, { isolate: 'yes' },
      { allow_processes: ['\\\\server\\share\\x.exe'] }, { linux_watch_roots: ['relative'] }, { extra: 1 }]) {
      expect(validateRansomguardPolicy(bad).length).toBeGreaterThan(0);
    }
  });
});

describe('detections and measurements', () => {
  const row = (stop: number, files: number, status = 'blocked') => ({
    event_key: 'k', occurred_at: '2026-12-24T10:00:00Z', device_id: 'D', hostname: 'h', severity: 'critical', rule_id: 'ransomguard.mass_encryption',
    rule_description: 'x', response_status: status, process_name: 'evil.exe', process_path: 'C:\\x\\evil.exe',
    raw_event: { action: status === 'blocked' ? 'stopped' : 'refused', stop_ms: stop, files_changed_before_stop: files, tree_root: { pid: 42 }, killed: [{ pid: 42 }] },
  });
  it('shapes a detection and summarises stop times', () => {
    const d = shapeDetection(row(80, 12));
    expect(d).toMatchObject({ stopped: true, action: 'stopped', stop_ms: 80, files_changed_before_stop: 12, process: { pid: 42 } });
    const m = measurements([row(80, 12), row(120, 15), row(60, 10), row(500, 99, 'detected')].map(shapeDetection));
    expect(m).toEqual({ stops: 3, stop_ms: { median: 80, p95: 120, max: 120 }, files_seen_before_stop: { median: 12, max: 15 } });
  });
  it('reads the guard mode from module health', () => {
    expect(guardHealth({ state: 'healthy', detail: 'protect mode; 10 files in 10s; isolate recommend' })).toMatchObject({ mode: 'protect' });
    expect(guardHealth(null)).toMatchObject({ state: 'unknown', mode: null });
  });
});
