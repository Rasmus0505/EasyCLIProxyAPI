import { expect, it, spyOn } from 'bun:test';
import {
  bindingByEmail, bindingForFile, codexAuthFile, parseCodexAccountLines, suggestedCodexName,
  persistCodexLogin, type CodexBindingSummary, type CodexLoginResult,
} from '../src/services/codexAccountBindings';
import { managementApi } from '../src/services/managementApi';

const result: CodexLoginResult = {
  email: 'User@Example.com', accessToken: 'at', refreshToken: 'rt', idToken: 'id',
  accountId: '12345678-aaaa-bbbb-cccc-1234567890ab', userId: 'user', planType: 'plus',
  expiresIn: 3600, expiresAt: '2026-12-18T00:00:00Z', obtainedAt: '2026-12-17T23:00:00Z', tokenType: 'Bearer',
};

const binding = (overrides: Partial<CodexBindingSummary> = {}): CodexBindingSummary => ({
  id: 'binding-1', scope: 'local', name: 'codex-12345678-user@example.com-plus.json',
  email: 'user@example.com', accountId: '12345678-aaaa-bbbb-cccc-1234567890ab',
  createdAt: '', lastLoginAt: '', lastError: '', hasSecret: true, ...overrides,
});

it('builds a CPA Codex credential without login secrets', () => {
  expect(codexAuthFile(result)).toEqual({
    type: 'codex', email: 'User@Example.com', access_token: 'at', refresh_token: 'rt', id_token: 'id',
    account_id: result.accountId, plan_type: 'plus', expired: result.expiresAt, last_refresh: result.obtainedAt,
  });
  expect(suggestedCodexName(result)).toBe('codex-12345678-User@Example.com-plus.json');
});

it('matches a binding by file name, then account id and member', () => {
  const file = { type: 'codex', name: 'renamed.json', email: 'user@example.com', account_id: result.accountId };
  expect(bindingForFile([binding()], file)?.id).toBe('binding-1');
  expect(bindingForFile([binding({ accountId: 'other', email: 'other@example.com' })], file)).toBeUndefined();
});

it('finds an existing binding by email without creating another one', () => {
  expect(bindingByEmail([binding()], ' USER@example.com ')?.id).toBe('binding-1');
  expect(bindingByEmail([binding()], 'other@example.com')).toBeUndefined();
});

it('batch persistence matches an existing credential instead of the opened target', async () => {
  const clique = { type: 'codex', name: 'clique.json', email: 'clique@example.com', account_id: 'clique-account', access_token: 'old-clique' };
  const ringgit = { type: 'codex', name: 'ringgit.json', email: 'ringgit@example.com', account_id: 'ringgit-account', access_token: 'old-ringgit' };
  const get = spyOn(managementApi, 'get').mockImplementation(async (path) => {
    if (path === '/credentials') return { files: [clique, ringgit] } as never;
    if (path === '/credentials/download') return ringgit as never;
    return {} as never;
  });
  const upload = spyOn(managementApi, 'uploadAuthFileContent').mockResolvedValue({ status: 'ok' });
  try {
    await persistCodexLogin({ ...result, email: 'ringgit@example.com', accountId: 'ringgit-account', idToken: 'new-id' });
    expect(upload.mock.calls[0][0]).toBe('ringgit.json');
    const saved = JSON.parse(upload.mock.calls[0][1]);
    expect(saved.account_id).toBe('ringgit-account');
    expect(saved.access_token).toBe('at');
  } finally {
    get.mockRestore();
    upload.mockRestore();
  }
});

it('parses batch email----password----2FA lines', () => {
  expect(parseCodexAccountLines('a@example.com----pass----SECRET\n\nb@example.com----pw2----')).toEqual([
    { email: 'a@example.com', password: 'pass', totpSecret: 'SECRET' },
    { email: 'b@example.com', password: 'pw2', totpSecret: '' },
  ]);
});
