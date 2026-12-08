import {
  APPROVED_QUERIES, findApprovedQuery, softwareQueryFor, validateQuery,
} from './approved-queries';

describe('the query catalogue is a closed set', () => {
  it('refuses raw SQL and VQL passed as a query key', () => {
    const attempts = [
      'SELECT * FROM file',
      "SELECT * FROM users; DROP TABLE endpoint;--",
      'SELECT * FROM carves',
      'LET x = exec(cmd="/bin/sh")',
      'SELECT * FROM execve()',
      '',
    ];
    for (const attempt of attempts) {
      const result = validateQuery(attempt, {});
      expect(result.valid).toBe(false);
      expect(result.errors[0]).toMatch(/arbitrary SQL and VQL are never accepted/);
    }
  });

  it('declares no query that takes a command, script or shell parameter', () => {
    for (const q of APPROVED_QUERIES) {
      for (const p of q.parameters) {
        expect(['command', 'script', 'shell', 'cmd', 'sql', 'vql', 'query', 'payload'])
          .not.toContain(p.name);
      }
    }
  });

  it('gives every query exactly one executable definition', () => {
    for (const q of APPROVED_QUERIES) {
      const definitions = [
        q.sql ? 'sql' : null,
        q.artifact ? 'artifact' : null,
        q.platformResolvedSql ? 'platform-resolved' : null,
      ].filter(Boolean);
      expect(definitions).toHaveLength(1);
    }
  });

  it('matches backend to definition kind', () => {
    for (const q of APPROVED_QUERIES) {
      if (q.backend === 'velociraptor') {
        expect(q.artifact).toBeTruthy();
        expect(q.sql).toBeUndefined();
      }
      if (q.backend === 'osquery') {
        expect(q.artifact).toBeUndefined();
        expect(q.sql || q.platformResolvedSql).toBeTruthy();
      }
    }
  });

  it('never ships a SELECT * to an endpoint', () => {
    for (const q of APPROVED_QUERIES) {
      if (q.sql) expect(q.sql).not.toMatch(/SELECT\s+\*/i);
    }
  });

  it('bounds every osquery result set with a LIMIT', () => {
    for (const q of APPROVED_QUERIES) {
      if (q.sql) expect(q.sql).toMatch(/LIMIT\s+\d+/i);
    }
  });

  it('puts every Velociraptor artefact behind the forensics capability', () => {
    for (const q of APPROVED_QUERIES) {
      if (q.backend === 'velociraptor') {
        expect(q.capability).toBe('endpoint:forensics');
      }
    }
  });
});

describe('parameter validation', () => {
  it('requires a required parameter', () => {
    const result = validateQuery('file.hash', {});
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toMatch(/Missing required parameter 'path'/);
  });

  it('rejects an unexpected parameter rather than ignoring it', () => {
    const result = validateQuery('processes.running', { sql: 'SELECT * FROM file' });
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toMatch(/Unexpected parameter 'sql'/);
  });

  it('rejects a path that is not absolute', () => {
    const result = validateQuery('file.hash', { path: '../../etc/shadow' });
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toMatch(/not a valid path/);
  });

  it('accepts a well-formed absolute path on both platform conventions', () => {
    expect(validateQuery('file.hash', { path: '/usr/bin/curl' }).valid).toBe(true);
    expect(validateQuery('file.hash', { path: 'C:\\Windows\\System32\\cmd.exe' }).valid).toBe(true);
  });

  it('rejects a process name carrying quote or statement-terminator characters', () => {
    for (const name of ["a'; DROP TABLE x;--", 'a" OR 1=1', 'a;b', 'a`b']) {
      const result = validateQuery('processes.by_name', { name });
      expect(result.valid).toBe(false);
    }
  });

  it('refuses a query the target platform cannot answer', () => {
    const result = validateQuery('persistence.scheduled_tasks', {}, 'linux');
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toMatch(/cannot answer on linux/);
  });

  it('allows a wildcard-platform query on any platform', () => {
    for (const platform of ['windows', 'darwin', 'linux']) {
      expect(validateQuery('processes.running', {}, platform).valid).toBe(true);
    }
  });
});

describe('platform-resolved software query', () => {
  it('returns a different, valid table per platform', () => {
    expect(softwareQueryFor('windows')).toMatch(/FROM programs/);
    expect(softwareQueryFor('darwin')).toMatch(/FROM apps/);
    expect(softwareQueryFor('linux')).toMatch(/deb_packages|rpm_packages/);
  });

  it('leaves no placeholder table in any resolved query', () => {
    for (const platform of ['windows', 'darwin', 'linux', 'unknown']) {
      expect(softwareQueryFor(platform)).not.toMatch(/placeholder/i);
    }
  });
});

describe('lookup', () => {
  it('finds a known key and not an unknown one', () => {
    expect(findApprovedQuery('processes.running')).toBeDefined();
    expect(findApprovedQuery('processes.definitely_not_a_query')).toBeUndefined();
  });

  it('has no duplicate keys', () => {
    const keys = APPROVED_QUERIES.map((q) => q.key);
    expect(new Set(keys).size).toBe(keys.length);
  });
});
