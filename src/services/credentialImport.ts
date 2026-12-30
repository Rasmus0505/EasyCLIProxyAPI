import { convertAuthImportFile, type AuthImportUpload } from './authFileImport';
import { authFileName, isOAuthCredentialFile, normalizeOAuthProvider } from './authFiles';
import { credentialProvider, resolveCredentialAccountIdentity, sameCredentialAccount, type AuthFile } from './credentialSignIn';
import { isRecord, managementApi, readBoolean, readString, responseList } from './managementApi';
import { selectedTargetRevision } from './remoteCpa';
import { updateQuotaCache } from './quotaCache';
import { idleQuota, quotaKey } from './quotaService';

export type ImportPlan = { name: string; incoming: AuthFile; existing?: AuthFile };
export type ImportPreview = { entries: ImportPlan[]; invalid: number; conflicts: number; revision: number };

function containsLoginSecrets(value: unknown): boolean {
  if (!value || typeof value !== 'object') return false;
  return Object.entries(value).some(([key, child]) => /^(?:password|passwd|pwd|2fa|totp|mfa|otp|twofactor)(?:secret|key|seed|code)?$/i.test(key.replace(/[-_]/g, '')) || containsLoginSecrets(child));
}

export function planCredentialImports(inputs: AuthImportUpload[], current: AuthFile[], provider?: string, target?: AuthFile): ImportPreview {
  const preview: ImportPreview = { entries: [], invalid: 0, conflicts: 0, revision: selectedTargetRevision() };
  const names = new Set<string>();
  for (const input of inputs) {
    let payload: unknown;
    try { payload = JSON.parse(input.content.replace(/^\uFEFF/, '')); }
    catch { preview.invalid++; continue; }
    if (containsLoginSecrets(payload)) { preview.invalid++; continue; }
    const converted = convertAuthImportFile(input.name, payload, input.content);
    preview.invalid += converted.errors.length;
    for (const upload of converted.uploads) {
      const incoming: AuthFile = JSON.parse(upload.content.replace(/^\uFEFF/, ''));
      const identity = resolveCredentialAccountIdentity(incoming);
      if (!identity.provider || identity.invalid || (provider && identity.provider !== normalizeOAuthProvider(provider))
        || (incoming.type && incoming.provider && normalizeOAuthProvider(String(incoming.type)) !== identity.provider)
        || (identity.provider === 'codex' && !readString(incoming, 'access_token', 'refresh_token'))) {
        preview.invalid++; continue;
      }
      const matching = current.filter(file => isOAuthCredentialFile(file) && sameCredentialAccount(file, incoming));
      const uncertain = identity.provider === 'codex' && current.some(file => {
        const other = resolveCredentialAccountIdentity(file);
        return other.provider === identity.provider && other.member && other.member === identity.member && (!other.accountId || !identity.accountId);
      });
      const existing = target ? current.find(file => authFileName(file) === authFileName(target)) : matching[0];
      if (target ? !existing || !sameCredentialAccount(target, incoming) || !sameCredentialAccount(existing, incoming) : matching.length > 1 || uncertain) {
        preview.conflicts++; continue;
      }
      const name = existing ? authFileName(existing) : upload.name;
      const key = name.toLowerCase();
      const collision = current.some(file => authFileName(file).toLowerCase() === key && file !== existing);
      if (!/^[^\\/:*?"<>|\x00-\x1f]+\.json$/i.test(name) || collision || names.has(key) || preview.entries.some(entry => sameCredentialAccount(entry.incoming, incoming))) {
        preview.conflicts++; continue;
      }
      names.add(key);
      preview.entries.push({ name, incoming, existing });
    }
  }
  return preview;
}

export async function listImportCredentials() {
  const payload = await managementApi.get('/credentials');
  if (!isRecord(payload) || !Array.isArray(payload.files)) throw new Error('Credentials unavailable');
  return responseList(payload, 'files');
}

export function mergeRecoveredCredential(original: AuthFile, current: AuthFile, incoming: AuthFile): AuthFile {
  if (!sameCredentialAccount(current, incoming) || !sameCredentialAccount(original, incoming)) throw new Error('Identity mismatch');
  const restored: AuthFile = { ...original, disabled: readBoolean(current, 'disabled') || readBoolean(original, 'disabled') };
  const fields = ['access_token', 'refresh_token', 'id_token', 'expired', 'expires_at', 'expires_in', 'last_refresh', 'token_type', 'scope', 'session_token', 'cookie', 'api_key'];
  if (!['access_token', 'refresh_token', 'session_token', 'cookie', 'api_key'].some(field => typeof incoming[field] === 'string' && incoming[field].trim())) throw new Error('Missing token');
  for (const field of fields) {
    delete restored[field];
    if (incoming[field] != null) restored[field] = incoming[field];
  }
  for (const field of ['requires_sign_in', 'renewal_state', 'status_message', 'last_error', 'access_token_expires_at']) delete restored[field];
  if (credentialProvider(current) === 'codex' && !restored.account_id) restored.account_id = resolveCredentialAccountIdentity(current).accountId;
  return restored;
}

export async function applyCredentialImports(preview: ImportPreview) {
  let saved = 0;
  const unchanged = () => preview.revision === selectedTargetRevision();
  if (!unchanged()) throw new Error('Target changed');
  const latest = await listImportCredentials();
  for (const { name, incoming, existing } of preview.entries) {
    if (!unchanged()) break;
    try {
      const current = latest.find(file => authFileName(file).toLowerCase() === name.toLowerCase());
      let content = incoming;
      if (existing) {
        if (!current || !isOAuthCredentialFile(current) || !sameCredentialAccount(current, existing) || quotaKey(current) !== quotaKey(existing)) continue;
        const downloaded = await managementApi.get('/credentials/download', { name });
        const original = typeof downloaded === 'string' ? JSON.parse(downloaded) : downloaded;
        if (!isRecord(original)) continue;
        content = mergeRecoveredCredential(original, current, incoming);
      } else if (current || latest.some(file => sameCredentialAccount(file, incoming))) continue;
      if (!unchanged()) break;
      await managementApi.uploadAuthFileContent(name, JSON.stringify(content));
      saved++;
      if (current && unchanged()) updateQuotaCache(cache => ({ ...cache, [quotaKey(current)]: idleQuota() }));
    } catch { continue; }
  }
  return saved;
}
