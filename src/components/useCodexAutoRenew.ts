import { useEffect } from 'react';
import { publishGlobalNotice } from '../appNotice';
import { authFileName, dedupeAuthFiles } from '../services/authFiles';
import {
  bindingForFile, codexBindingScope, isCodexCredential, listCodexBindings,
  renewCodexCredential, type CodexBindingSummary,
} from '../services/codexAccountBindings';
import {
  credentialNeedsSignIn, currentCredentialConnectionFingerprint,
} from '../services/credentialSignIn';
import { invalidateCredentialsCache, managementApi, responseList } from '../services/managementApi';
import { getQuotaCacheSnapshot } from '../services/quotaCache';
import { quotaKey } from '../services/quotaService';

const CHECK_INTERVAL_MS = 120_000;
const attempts = new Map<string, number>();
const inFlight = new Set<string>();

const retryDelay = (error: unknown): number => {
  const text = String(error);
  if (text.includes('totp_required') || text.includes('email_verification_required') || text.includes('phone_verification_required') || text.includes('verification_required')) {
    return 30 * 60_000;
  }
  if (text.startsWith('rate_limited:')) {
    const seconds = Number(text.slice('rate_limited:'.length));
    return (Number.isFinite(seconds) ? Math.max(1, seconds) : 30) * 1000;
  }
  return 10 * 60_000;
};

export function useCodexAutoRenewWatch(enabled: boolean, targetRevision?: number) {
  useEffect(() => {
    if (!enabled) return undefined;
    let disposed = false;
    let timer: number | undefined;
    let running = false;

    const run = async () => {
      if (running || disposed) return;
      running = true;
      const scope = codexBindingScope();
      try {
        const bindings = await listCodexBindings(scope, true);
        if (!bindings.length || disposed || currentCredentialConnectionFingerprint() !== scope) return;
        const files = dedupeAuthFiles(responseList(await managementApi.get('/credentials'), 'files'));
        const quotas = getQuotaCacheSnapshot();
        for (const file of files) {
          if (disposed) return;
          if (!isCodexCredential(file) || !credentialNeedsSignIn(file, quotas[quotaKey(file)])) continue;
          const binding = bindingForFile(bindings, file);
          if (!binding) continue;
          const key = `${scope}:${authFileName(file)}:${binding.id}`;
          const now = Date.now();
          if (inFlight.has(key) || (attempts.get(key) ?? 0) > now) continue;
          inFlight.add(key);
          try {
            await renewCodexCredential(file, binding);
            attempts.delete(key);
            invalidateCredentialsCache();
            publishGlobalNotice({ key: 'credentialEntry.autoRenewSuccess', variables: { name: authFileName(file) } }, 'success');
          } catch (error) {
            attempts.set(key, now + retryDelay(error));
          } finally {
            inFlight.delete(key);
          }
        }
      } catch {
        // Keep the renewal worker quiet; the sign-in banner remains authoritative.
      } finally {
        running = false;
      }
    };

    void run();
    timer = window.setInterval(() => void run(), CHECK_INTERVAL_MS);
    return () => {
      disposed = true;
      if (timer !== undefined) window.clearInterval(timer);
    };
  }, [enabled, targetRevision]);
}
