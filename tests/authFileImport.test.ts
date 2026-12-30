import { describe, expect, it } from 'bun:test';
import { convertAuthImportFile } from '../src/services/authFileImport';

describe('auth file import conversion', () => {
  it('converts a Sub2API account export into a Codex credential', () => {
    const payload = {
      accounts: [{
        email: 'user@example.com',
        type: 'codex',
        tokens: {
          email: 'user@example.com',
          account_id: '027717a3-98b2-449d-8fa3-c31cc4d8ec43',
          access_token: 'access-token',
          refresh_token: 'refresh-token',
          id_token: 'id-token',
          expired: '2026-12-26T11:22:45Z',
          last_refresh: '2026-12-16T11:22:45Z',
        },
      }],
    };

    const result = convertAuthImportFile('clique.sucrose_8h_icloud.com.sub2.json', payload, JSON.stringify(payload));

    expect(result.errors).toEqual([]);
    expect(result.uploads).toHaveLength(1);
    expect(result.uploads[0].name.startsWith('codex-027717a3-user@example.com')).toBe(true);
    expect(JSON.parse(result.uploads[0].content)).toMatchObject({
      type: 'codex',
      email: 'user@example.com',
      account_id: '027717a3-98b2-449d-8fa3-c31cc4d8ec43',
      access_token: 'access-token',
      refresh_token: 'refresh-token',
      id_token: 'id-token',
    });
  });

  it('passes an ordinary CPA credential through unchanged', () => {
    const payload = { type: 'codex', access_token: 'token' };
    const raw = JSON.stringify(payload);
    expect(convertAuthImportFile('codex-user.json', payload, raw)).toEqual({
      uploads: [{ name: 'codex-user.json', content: raw }],
      errors: [],
    });
  });
});
