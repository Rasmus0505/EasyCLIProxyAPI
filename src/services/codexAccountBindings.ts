import { authFileName, isOAuthCredentialFile, normalizeOAuthProvider } from './authFiles';
import { mergeRecoveredCredential } from './credentialImport';
import {
  credentialProvider, currentCredentialConnectionFingerprint,
  resolveCredentialAccountIdentity, sameCredentialAccount, type AuthFile,
} from './credentialSignIn';
import { invalidateCredentialsCache, isRecord, managementApi, responseList } from './managementApi';
import { getCurrentLocale, translate } from '../i18n';
import { invoke } from './platform';
import { idleQuota, quotaKey } from './quotaService';
import { updateQuotaCache } from './quotaCache';

export type CodexLoginResult = {
  email: string; accessToken: string; refreshToken: string; idToken: string;
  accountId: string; userId: string; planType: string; expiresIn: number;
  expiresAt: string; obtainedAt: string; tokenType: string;
};

export type CodexBindingSummary = {
  id: string; scope: string; name: string; email: string; accountId: string;
  createdAt: string; lastLoginAt: string; lastError: string; hasSecret: boolean;
};

export type CodexAccountInput = { email: string; password: string; totpSecret: string; proxy?: string };

export const codexBindingScope = () => currentCredentialConnectionFingerprint();

export const codexLoginErrorMessage = (error: unknown): string => {
  const raw = typeof error === 'string' ? error.trim() : error instanceof Error ? error.message.trim() : '';
  if (!raw) return translate(getCurrentLocale(), 'credentialEntry.loginFailedGeneric');
  if (raw === 'verification_required') return translate(getCurrentLocale(), 'credentialEntry.loginVerificationRequired');
  if (raw === 'totp_required') return translate(getCurrentLocale(), 'credentialEntry.loginTotpRequired');
  if (raw === 'email_verification_required') return translate(getCurrentLocale(), 'credentialEntry.loginEmailRequired');
  if (raw === 'phone_verification_required') return translate(getCurrentLocale(), 'credentialEntry.loginPhoneRequired');
  if (raw.startsWith('rate_limited:')) return translate(getCurrentLocale(), 'credentialEntry.loginRateLimited', { seconds: raw.slice(12) });
  if (/密码验证失败|password/i.test(raw)) return translate(getCurrentLocale(), 'credentialEntry.loginPasswordInvalid');
  return raw;
};

export async function loginCodexAccount(input: CodexAccountInput): Promise<CodexLoginResult> {
  try {
    return await invoke<CodexLoginResult>('codex_account_login', {
      email: input.email.trim(), password: input.password,
      totpSecret: input.totpSecret, proxy: input.proxy?.trim() || undefined,
    });
  } catch (error) { throw new Error(codexLoginErrorMessage(error)); }
}

export async function listCodexBindings(
  scope = codexBindingScope(),
  includeAllScopes = false,
): Promise<CodexBindingSummary[]> {
  try {
    const value = await invoke<CodexBindingSummary[]>('codex_binding_list', { scope: includeAllScopes ? '' : scope });
    return Array.isArray(value) ? value as CodexBindingSummary[] : [];
  } catch { return []; }
}

export async function saveCodexBinding(
  input: CodexAccountInput & { scope?: string; name: string; accountId: string; allowUpdate?: boolean },
): Promise<CodexBindingSummary> {
  let binding: CodexBindingSummary;
  try {
    binding = await invoke<CodexBindingSummary>('codex_binding_save', {
      scope: input.scope || codexBindingScope(), name: input.name,
      email: input.email.trim(), accountId: input.accountId,
      password: input.password, totpSecret: input.totpSecret,
      proxy: input.proxy?.trim() || undefined,
      allowUpdate: input.allowUpdate === true,
    });
  } catch (error) {
    const raw = typeof error === 'string' ? error : error instanceof Error ? error.message : '';
    if (raw.startsWith('already_bound:')) {
      throw new Error(translate(getCurrentLocale(), 'credentialEntry.bindingAlreadyExists', {
        name: raw.slice('already_bound:'.length),
      }));
    }
    throw error;
  }
  notifyBindingsChanged();
  return binding;
}

export async function deleteCodexBinding(id: string, scope = codexBindingScope()): Promise<void> {
  await invoke<boolean>('codex_binding_delete', { scope, id });
  notifyBindingsChanged();
}

export async function loginWithCodexBinding(binding: CodexBindingSummary): Promise<CodexLoginResult> {
  try {
    return await invoke<CodexLoginResult>('codex_binding_login', {
      scope: binding.scope || codexBindingScope(), id: binding.id,
    });
  } catch (error) { throw new Error(codexLoginErrorMessage(error)); }
}

export function codexAuthFile(result: CodexLoginResult): AuthFile {
  return {
    type: 'codex', email: result.email, access_token: result.accessToken,
    refresh_token: result.refreshToken, id_token: result.idToken,
    account_id: result.accountId, plan_type: result.planType,
    expired: result.expiresAt, last_refresh: result.obtainedAt,
  };
}

export function suggestedCodexName(result: CodexLoginResult): string {
  const base = ['codex', result.accountId.slice(0, 8), result.email, result.planType || 'plus']
    .filter(Boolean).join('-').replace(/[^A-Za-z0-9@._+-]+/g, '-')
    .replace(/-+/g, '-').replace(/^[.-]+|[.-]+$/g, '');
  return `${base || 'codex-account'}.json`;
}

export function bindingForFile(bindings: readonly CodexBindingSummary[], file: AuthFile): CodexBindingSummary | undefined {
  if (credentialProvider(file) !== 'codex') return undefined;
  const name = authFileName(file);
  const identity = resolveCredentialAccountIdentity(file);
  return bindings.find((b) => b.name.toLowerCase() === name.toLowerCase())
    || bindings.find((b) => Boolean(identity.accountId && b.accountId === identity.accountId) && (!identity.member || b.email.toLowerCase() === identity.member))
    || bindings.find((b) => Boolean(identity.accountId && b.accountId === identity.accountId))
    || bindings.find((b) => Boolean(identity.member && b.email.toLowerCase() === identity.member));
}

export function bindingByEmail(bindings: readonly CodexBindingSummary[], email: string): CodexBindingSummary | undefined {
  const normalized = email.trim().toLowerCase();
  return normalized ? bindings.find((binding) => binding.email.trim().toLowerCase() === normalized) : undefined;
}

export const isCodexCredential = (file: AuthFile): boolean =>
  isOAuthCredentialFile(file) && normalizeOAuthProvider(credentialProvider(file)) === 'codex';

async function nextAvailableName(base: string, current: readonly AuthFile[]): Promise<string> {
  const existing = new Set(current.map((file) => authFileName(file).toLowerCase()));
  if (!existing.has(base.toLowerCase())) return base;
  const stem = base.replace(/\.json$/i, '');
  for (let index = 2; index < 1000; index += 1) {
    const candidate = `${stem}-${index}.json`;
    if (!existing.has(candidate.toLowerCase())) return candidate;
  }
  throw new Error(translate(getCurrentLocale(), 'credentialEntry.failed'));
}

async function downloadCredential(name: string): Promise<AuthFile | null> {
  const downloaded = await managementApi.get('/credentials/download', { name });
  if (isRecord(downloaded)) return downloaded;
  if (typeof downloaded !== 'string') return null;
  try { const parsed: unknown = JSON.parse(downloaded); return isRecord(parsed) ? parsed : null; }
  catch { return null; }
}

export async function persistCodexLogin(result: CodexLoginResult, target?: AuthFile): Promise<{ name: string; incoming: AuthFile }> {
  const incoming = codexAuthFile(result);
  const current = responseList(await managementApi.get('/credentials'), 'files');
  const existing = target || current.find((file) => isCodexCredential(file) && sameCredentialAccount(file, incoming));
  if (target && existing && !sameCredentialAccount(existing, incoming)) {
    throw new Error(translate(getCurrentLocale(), 'credentialEntry.loginAccountMismatch'));
  }
  const name = existing ? authFileName(existing) : await nextAvailableName(suggestedCodexName(result), current);
  let content = incoming;
  if (existing) {
    const original = await downloadCredential(name).catch(() => null);
    content = mergeRecoveredCredential(original ?? existing, existing, incoming);
  }
  await managementApi.uploadAuthFileContent(name, JSON.stringify(content, null, 2));
  invalidateCredentialsCache();
  if (existing) updateQuotaCache((cache) => ({ ...cache, [quotaKey(existing)]: idleQuota() }));
  return { name, incoming };
}

export async function importCodexAccount(
  input: CodexAccountInput, target?: AuthFile, remember = true, allowExistingBinding = false,
): Promise<CodexLoginResult> {
  if (!allowExistingBinding) {
    const existing = bindingByEmail(await listCodexBindings(undefined, true), input.email);
    if (existing) {
      throw new Error(translate(getCurrentLocale(), 'credentialEntry.accountAlreadyBound', {
        email: existing.email, name: existing.name,
      }));
    }
  }
  const result = await loginCodexAccount(input);
  if (!result.accountId) throw new Error(translate(getCurrentLocale(), 'credentialEntry.loginNoAccountId'));
  const { name } = await persistCodexLogin(result, target);
  if (remember) {
    await saveCodexBinding({
      ...input, scope: codexBindingScope(), name, accountId: result.accountId,
      allowUpdate: allowExistingBinding,
    });
  }
  return result;
}

export async function renewCodexCredential(
  file: AuthFile, binding: CodexBindingSummary,
): Promise<CodexLoginResult> {
  if (!isCodexCredential(file)) throw new Error(translate(getCurrentLocale(), 'credentialEntry.autoRenewUnsupported'));
  const result = await loginWithCodexBinding(binding);
  const incoming = codexAuthFile(result);
  if (!sameCredentialAccount(file, incoming)) throw new Error(translate(getCurrentLocale(), 'credentialEntry.loginAccountMismatch'));
  const name = authFileName(file);
  const original = await downloadCredential(name) ?? file;
  const merged = mergeRecoveredCredential(original, file, incoming);
  await managementApi.uploadAuthFileContent(name, JSON.stringify(merged, null, 2));
  invalidateCredentialsCache();
  updateQuotaCache((cache) => ({ ...cache, [quotaKey(file)]: idleQuota() }));
  notifyBindingsChanged();
  return result;
}

export function parseCodexAccountLines(text: string): CodexAccountInput[] {
  return text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean).map((line) => {
    const [email = '', password = '', totpSecret = ''] = line.split('----');
    return { email: email.trim(), password, totpSecret: totpSecret.trim() };
  }).filter((item) => Boolean(item.email && item.password));
}

export const CODEX_BINDINGS_CHANGED_EVENT = 'easy-cli-proxy-api.codex-bindings-changed';
export const notifyBindingsChanged = (): void => { try { window.dispatchEvent(new Event(CODEX_BINDINGS_CHANGED_EVENT)); } catch {} };
export const subscribeCodexBindings = (listener: () => void): (() => void) => {
  window.addEventListener(CODEX_BINDINGS_CHANGED_EVENT, listener);
  return () => window.removeEventListener(CODEX_BINDINGS_CHANGED_EVENT, listener);
};

export const bindingStatusText = (binding: CodexBindingSummary | undefined): string => {
  if (!binding) return translate(getCurrentLocale(), 'credentialEntry.autoRenewUnavailable');
  if (binding.lastError) return translate(getCurrentLocale(), 'credentialEntry.autoRenewLastError', { error: codexLoginErrorMessage(binding.lastError) });
  if (binding.lastLoginAt) return translate(getCurrentLocale(), 'credentialEntry.autoRenewLastLogin', { time: binding.lastLoginAt });
  return translate(getCurrentLocale(), 'credentialEntry.autoRenewReady');
};

export const codexBindingIdentity = (binding: CodexBindingSummary): string =>
  [binding.email, binding.accountId].filter(Boolean).join(' · ');
