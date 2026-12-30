import { expect, it, spyOn } from 'bun:test';
import { applyCredentialImports, mergeRecoveredCredential, planCredentialImports } from '../src/services/credentialImport';
import { managementApi } from '../src/services/managementApi';

const original = { type: 'codex', account_id: 'team', email: 'first@example.test', disabled: true, proxy_url: 'http://localhost:1234', priority: 5, note: 'preserve', access_token: 'old', refresh_token: 'stale' };
const existing = { provider: 'codex', email: original.email, id_token: { chatgpt_account_id: original.account_id }, disabled: true, name: 'previous.json', auth_index: 'idx' };
const incoming = { type: 'codex', account_id: 'team', email: original.email, access_token: 'new', disabled: false, priority: 0 };
const file = (payload: unknown, name = 'new.json') => ({ name, content: JSON.stringify(payload) });

it('restores only the selected member and workspace, retaining local routing and disabled status', async () => {
  const inputs = [file({ accounts: [{ tokens: incoming }, { tokens: { ...incoming, email: 'other@example.test' } }] }), file({ ...incoming, account_id: 'other' })];
  const plan = planCredentialImports(inputs, [existing], 'codex', existing);
  expect(plan.entries.map(entry => entry.name)).toEqual([existing.name]);
  expect(plan.conflicts).toBe(2);
  const read = spyOn(managementApi, 'get').mockImplementation(async path => (path === '/credentials' ? { files: [existing] } : original) as never);
  const upload = spyOn(managementApi, 'uploadAuthFileContent').mockResolvedValue({ status: 'ok' });
  const patch = spyOn(managementApi, 'patch');
  try {
    expect(await applyCredentialImports(plan)).toBe(1);
    expect(upload).toHaveBeenCalledTimes(1);
    expect(upload.mock.calls[0][0]).toBe(existing.name);
    const content = JSON.parse(upload.mock.calls[0][1]);
    expect(content).toMatchObject({ disabled: true, priority: 5, proxy_url: original.proxy_url, note: 'preserve', access_token: 'new' });
    expect(content.refresh_token).toBeUndefined();
    expect(patch).not.toHaveBeenCalled();
  } finally { read.mockRestore(); upload.mockRestore(); patch.mockRestore(); }
});

it('rejects mismatched identities, duplicates, invalid files and filename collisions', () => {
  expect(() => mergeRecoveredCredential({ ...original, account_id: 'different' }, existing, incoming)).toThrow();
  const other = { ...incoming, email: 'other@example.test' };
  const plan = planCredentialImports([file(other, existing.name), file([other, other, {}]), file({ ...incoming, type: 'claude' }), file({ ...incoming, account_id: undefined })], [existing], 'codex');
  expect(plan.entries).toHaveLength(1);
  expect(plan.invalid).toBe(2);
  expect(plan.conflicts).toBe(3);
});

it('does not overwrite an account added after preview', async () => {
  const plan = planCredentialImports([file(incoming)], []);
  const read = spyOn(managementApi, 'get').mockResolvedValue({ files: [existing] } as never);
  const upload = spyOn(managementApi, 'uploadAuthFileContent');
  try {
    expect(await applyCredentialImports(plan)).toBe(0);
    expect(upload).not.toHaveBeenCalled();
  } finally { read.mockRestore(); upload.mockRestore(); }
});

it('rejects JSON containing passwords or second-factor seeds before upload', () => {
  const plan = planCredentialImports([file({ ...incoming, password: 'dummy' }), file({ ...incoming, extra: { totp_secret: 'dummy' } })], []);
  expect(plan.entries).toHaveLength(0);
  expect(plan.invalid).toBe(2);
});
