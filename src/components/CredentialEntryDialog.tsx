import { useEffect, useRef, useState } from 'react';
import { ClipboardPaste, FileJson, KeyRound, Link2, LoaderCircle, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react';
import { useI18n } from '../i18n';
import { usePrivacyMask } from '../privacy';
import {
  bindingByEmail, bindingForFile, bindingStatusText, codexBindingIdentity, codexLoginErrorMessage,
  deleteCodexBinding, importCodexAccount, listCodexBindings, parseCodexAccountLines,
  renewCodexCredential, subscribeCodexBindings, type CodexBindingSummary,
} from '../services/codexAccountBindings';
import { applyCredentialImports, listImportCredentials, planCredentialImports, type ImportPreview } from '../services/credentialImport';
import { credentialProvider, type AuthFile } from '../services/credentialSignIn';
import { managementApi } from '../services/managementApi';
import { isTauri, openMany } from '../services/platform';
import { onConnectionTargetChange, selectedTargetRevision } from '../services/remoteCpa';
import { Checkbox } from './Checkbox';
import { Dialog } from './Dialog';
import './CredentialEntryDialog.css';

type Method = 'account' | 'paste' | 'files' | 'link';

type Props = {
  target?: AuthFile;
  provider?: string;
  onClose: () => void;
  onBrowser: (linkOnly: boolean) => void;
  onImported: (count: number) => void;
};

export function CredentialEntryDialog({ target, provider = target && credentialProvider(target), onClose, onBrowser, onImported }: Props) {
  const { t } = useI18n();
  const privacy = usePrivacyMask();
  const isCodex = credentialProvider(target ?? {}) === 'codex' || (provider || '').toLowerCase() === 'codex';
  const allowAccount = !provider || isCodex;
  const [method, setMethod] = useState<Method | null>(allowAccount ? 'account' : null);
  const [paste, setPaste] = useState(false);
  const [text, setText] = useState('');
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const [bindings, setBindings] = useState<CodexBindingSummary[]>([]);
  const [rebind, setRebind] = useState(false);
  const [email, setEmail] = useState(target ? String(target.email ?? '') : '');
  const [password, setPassword] = useState('');
  const [totpSecret, setTotpSecret] = useState('');
  const [proxy, setProxy] = useState('');
  const [remember, setRemember] = useState(true);
  const [batch, setBatch] = useState(false);
  const [batchText, setBatchText] = useState('');
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState('');
  const [error, setError] = useState('');
  const input = useRef<HTMLInputElement>(null);
  const locked = useRef(false);
  const revision = useRef(selectedTargetRevision());
  const binding = target ? bindingForFile(bindings, target) : undefined;

  useEffect(() => onConnectionTargetChange(connection => {
    if (connection.revision !== revision.current) onClose();
  }), [onClose]);

  useEffect(() => {
    if (!allowAccount) return undefined;
    let active = true;
    const refresh = () => {
      void listCodexBindings(undefined, true).then(next => { if (active) setBindings(next); });
    };
    refresh();
    const unsubscribe = subscribeCodexBindings(refresh);
    return () => { active = false; unsubscribe(); };
  }, [allowAccount]);

  useEffect(() => {
    if (target && binding) setEmail(String(target.email ?? binding.email ?? ''));
  }, [binding, target]);

  const perform = async (action: () => Promise<void>) => {
    if (locked.current) return;
    locked.current = true; setBusy(true); setError(''); setProgress('');
    try { await action(); } catch (cause) {
      setError(cause instanceof Error ? cause.message : t('credentialEntry.failed'));
    } finally {
      locked.current = false; setBusy(false); setProgress('');
    }
  };

  const inspect = async (files: { name: string; content: string }[]) => {
    if (!files.length) return;
    if (files.length > 100 || files.some(file => file.content.length > 4 * 1024 * 1024)) throw new Error(t('credentialEntry.failed'));
    const result = planCredentialImports(files, await listImportCredentials(), provider, target);
    setPreview(result);
    setMethod('paste');
  };

  const pick = () => {
    setError(''); setPreview(null); setPaste(false); setText('');
    setMethod('files');
    if (!isTauri()) { input.current?.click(); return; }
    void perform(async () => {
      const paths = await openMany({ title: t('credentialEntry.files'), filters: [{ name: 'JSON', extensions: ['json'] }] });
      if (paths.length) await inspect(await managementApi.readAuthImportFiles(paths));
    });
  };

  const submitJson = () => void perform(async () => {
    if (!preview) {
      const content = text.trim();
      let parts = [content];
      try { JSON.parse(content); } catch {
        const lines = content.split(/\r?\n/).filter(line => line.trim());
        if (lines.every(line => line.trim().startsWith('{') && line.trim().endsWith('}'))) parts = lines;
      }
      await inspect(parts.map((part, index) => ({ name: `clipboard-${Date.now()}-${index + 1}.json`, content: part })));
      return;
    }
    const saved = await applyCredentialImports(preview);
    if (saved) onImported(saved);
    if (saved === preview.entries.length) { onClose(); return; }
    setError(t('credentialEntry.partial', { saved, failed: preview.entries.length - saved }));
    setPreview(null); setText('');
  });

  const renew = () => void perform(async () => {
    if (!target || !binding) return;
    await renewCodexCredential(target, binding);
    onImported(1);
    onClose();
  });

  const unbind = () => void perform(async () => {
    if (!binding) return;
    await deleteCodexBinding(binding.id, binding.scope);
    setBindings(await listCodexBindings(undefined, true));
    setRebind(true);
  });

  const submitAccount = () => void perform(async () => {
    if (target && binding && !rebind) { await renewCodexCredential(target, binding); onImported(1); onClose(); return; }
    const inputs = batch ? parseCodexAccountLines(batchText) : [{ email: email.trim(), password, totpSecret: totpSecret.trim() }];
    if (!inputs.length) throw new Error(t(batch ? 'credentialEntry.accountEmpty' : 'credentialEntry.accountEmail'));
    if (!batch && !inputs[0].email.includes('@')) throw new Error(t('credentialEntry.accountRequiresEmail'));
    if (!batch && !inputs[0].password) throw new Error(t('credentialEntry.accountRequiresPassword'));
    const accountTarget = batch ? undefined : target;
    const allowExistingBinding = !batch && Boolean(target && rebind);
    let saved = 0;
    const errors: string[] = [];
    for (let index = 0; index < inputs.length; index += 1) {
      const item = inputs[index];
      setProgress(t('credentialEntry.accountProgress', { current: index + 1, total: inputs.length, email: item.email }));
      const existing = bindingByEmail(bindings, item.email);
      if (existing && !allowExistingBinding) {
        errors.push(`${item.email}: ${t('credentialEntry.accountAlreadyBound', { email: existing.email, name: existing.name })}`);
        continue;
      }
      try {
        await importCodexAccount({ ...item, proxy: proxy.trim() || undefined }, accountTarget, remember, allowExistingBinding);
        saved += 1;
      } catch (cause) {
        errors.push(`${item.email}: ${codexLoginErrorMessage(cause)}`);
      }
    }
    if (saved) onImported(saved);
    if (saved === inputs.length) { onClose(); return; }
    setError(t('credentialEntry.accountPartial', { saved, failed: inputs.length - saved, errors: errors.slice(0, 3).join(' · ') }));
  });

  const updates = preview?.entries.filter(entry => entry.existing).length ?? 0;

  return <Dialog size="sm" className="config-dialog credential-entry" scrollable busy={busy} closeDisabled={busy} onClose={onClose}
    title={t(target ? 'authFiles.signIn.action' : 'oauth.addAccount')}
    subtitle={target ? privacy.credentialName(target) : provider || t('credentialEntry.choose')}
    actions={<>
      <button type="button" className="secondary-button" disabled={busy} onClick={onClose}>{t('common.cancel')}</button>
      {method === 'account' ? <button type="button" className="primary-button" disabled={busy || (Boolean(binding) && !rebind) || (batch ? !batchText.trim() : !email.trim() || !password)} onClick={submitAccount}>
        {busy ? <LoaderCircle size={15} className="spin" /> : null}{t(batch ? 'credentialEntry.accountBatchSubmit' : 'credentialEntry.accountSubmit')}
      </button> : null}
      {method === 'paste' && (paste || preview) ? <button type="button" className="primary-button" disabled={busy || (preview ? !preview.entries.length : !text.trim())} onClick={submitJson}>
        {busy ? <LoaderCircle size={15} className="spin" /> : null}{preview ? t('credentialEntry.confirm', { count: preview.entries.length }) : t('credentialEntry.preview')}
      </button> : null}
    </>}>
    <div className="credential-methods">
      {allowAccount ? (
        <button type="button" className="secondary-button" disabled={busy} aria-pressed={method === 'account'} onClick={() => { setError(''); setPreview(null); setMethod('account'); }}><KeyRound size={18} />{t('credentialEntry.account')}</button>
      ) : null}
      <button type="button" className="secondary-button" disabled={busy} aria-pressed={method === 'paste'} onClick={() => { setError(''); setPreview(null); setPaste(true); setMethod('paste'); }}><ClipboardPaste size={18} />{t('credentialEntry.paste')}</button>
      <button type="button" className="secondary-button" disabled={busy} aria-pressed={method === 'files'} onClick={pick}><FileJson size={18} />{t('credentialEntry.files')}</button>
      <button type="button" className="secondary-button" disabled={busy} onClick={() => { onClose(); onBrowser(true); }}><Link2 size={18} />{t('credentialEntry.link')}</button>
    </div>
    <input ref={input} type="file" hidden multiple accept=".json,application/json" onChange={event => {
      const files = Array.from(event.currentTarget.files ?? []); event.currentTarget.value = '';
      void perform(async () => {
        if (files.length > 100 || files.some(file => file.size > 4 * 1024 * 1024 || !/\.json$/i.test(file.name))) throw new Error(t('credentialEntry.failed'));
        await inspect(await Promise.all(files.map(async file => ({ name: file.name, content: await file.text() }))));
      });
    }} />

    {method === 'account' && allowAccount ? (
      <div className="credential-account-panel">
        {target && binding && !rebind ? (
          <div className="credential-binding-card">
            <div className="credential-binding-head"><ShieldCheck size={18} /><strong>{t('credentialEntry.autoRenewBound')}</strong></div>
            <p>{t('credentialEntry.boundAccount', { account: privacy.text(codexBindingIdentity(binding), [binding.email, binding.accountId]) })}</p>
            <small>{bindingStatusText(binding)}</small>
            <div className="credential-binding-actions">
              <button type="button" className="primary-button small-button" disabled={busy} onClick={renew}><RefreshCw size={14} />{t('credentialEntry.autoRenewNow')}</button>
              <button type="button" className="secondary-button small-button" disabled={busy} onClick={() => setRebind(true)}>{t('credentialEntry.rebind')}</button>
              <button type="button" className="secondary-button small-button danger" disabled={busy} onClick={unbind}><Trash2 size={14} />{t('credentialEntry.unbind')}</button>
            </div>
          </div>
        ) : (
          <>
            <div className="credential-account-switch">
              <button type="button" className={!batch ? 'is-active' : ''} onClick={() => setBatch(false)}>{t('credentialEntry.accountSingle')}</button>
              <button type="button" className={batch ? 'is-active' : ''} onClick={() => setBatch(true)}>{t('credentialEntry.accountBatch')}</button>
            </div>
            {batch ? (
              <textarea className="credential-account-batch" autoFocus autoComplete="off" spellCheck={false} rows={7}
                placeholder="user@example.com----password----BASE32SECRET" disabled={busy} value={batchText} onChange={event => setBatchText(event.currentTarget.value)} />
            ) : (
              <div className="credential-account-fields">
                <label><span>{t('credentialEntry.accountEmail')}</span><input type="email" autoComplete="username" value={email} disabled={busy} onChange={event => setEmail(event.currentTarget.value)} /></label>
                <label><span>{t('credentialEntry.accountPassword')}</span><input type="password" autoComplete="current-password" value={password} disabled={busy} onChange={event => setPassword(event.currentTarget.value)} /></label>
                <label><span>{t('credentialEntry.accountTotp')}</span><input type="password" autoComplete="one-time-code" spellCheck={false} value={totpSecret} disabled={busy} onChange={event => setTotpSecret(event.currentTarget.value)} /></label>
                <label><span>{t('credentialEntry.accountProxy')}</span><input type="text" spellCheck={false} placeholder={t('credentialEntry.accountProxyPlaceholder')} value={proxy} disabled={busy} onChange={event => setProxy(event.currentTarget.value)} /></label>
              </div>
            )}
            <label className="credential-remember"><Checkbox checked={remember} onChange={event => setRemember(event.currentTarget.checked)} disabled={busy} /><span>{t('credentialEntry.accountRemember')}</span></label>
            <p>{t(batch ? 'credentialEntry.accountBatchHint' : 'credentialEntry.accountHint')}</p>
            {target && batch ? <p>{t('credentialEntry.accountBatchTargetHint')}</p> : null}
          </>
        )}
        {progress ? <p className="credential-progress" role="status"><LoaderCircle size={14} className="spin" />{progress}</p> : null}
      </div>
    ) : null}

    {method === 'paste' && !preview ? <textarea autoFocus autoComplete="off" spellCheck={false} rows={6} aria-label={t('credentialEntry.paste')} placeholder={t('credentialEntry.placeholder')} disabled={busy} value={text} onChange={event => setText(event.currentTarget.value)} /> : null}
    {preview ? <div className="credential-preview" role="status">
      <strong>{t('credentialEntry.summary', { added: preview.entries.length - updates, updates })}</strong>
      {preview.invalid || preview.conflicts ? <p>{t('credentialEntry.skipped', { invalid: preview.invalid, conflicts: preview.conflicts })}</p> : null}
      {preview.entries.map(entry => <div key={entry.name}><span>{privacy.credentialName({ ...entry.incoming, name: entry.name })}</span><b>{t(entry.existing ? 'credentialEntry.restore' : 'oauth.addAccount')}</b></div>)}
    </div> : null}
    {method !== 'account' ? <p>{t(target ? 'credentialEntry.restoreHint' : 'credentialEntry.hint')}</p> : null}
    {method !== 'account' && !paste && !preview ? <p>{t('credentialEntry.renewal')}</p> : null}
    {error ? <p role="alert">{error}</p> : null}
  </Dialog>;
}
