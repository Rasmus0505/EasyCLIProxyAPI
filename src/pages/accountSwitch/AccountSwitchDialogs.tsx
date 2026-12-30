import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle, Check, ChevronDown, ChevronUp, Copy, Download, Eye, EyeOff,
  KeyRound, Pencil, Plus, RefreshCw, ShieldAlert, Tag, Trash2, X,
} from 'lucide-react';
import { Checkbox } from '../../components/Checkbox';
import { Dialog } from '../../components/Dialog';
import { Select } from '../../components/Select';
import { Switch } from '../../components/Switch';
import { Tabs, type TabItem } from '../../components/Tabs';
import { useI18n } from '../../i18n';
import { usePrivacyMask } from '../../privacy';
import { copyTextToClipboard } from '../../services/clipboard';
import { isTauri, openMany } from '../../services/platform';
import { managementApi } from '../../services/managementApi';
import {
  accountSwitchApi, type AccountGroup, type AccountSummary, type CpaImportCandidate,
  type CodexAccountBatchImportInput,
  type GroupAction, type PlatformRuntimeStatus,
  type SwitchAccountOptions, type SwitchPlatformId,
} from '../../services/accountSwitch';
import { parseCodexAccountLines } from '../../services/codexAccountBindings';
import { cx, errorText, isProxyMode, toggleListValue, toggleSetValue } from './AccountSwitchHelpers';
import { BusyButton, SwitchDialogActions, SyncTargetsChecklist } from './AccountSwitchParts';

type AddTab = 'local' | 'account' | 'cpa' | 'json';
type AddAccountMode = 'single' | 'batch';
const ADD_TABS: readonly AddTab[] = ['local', 'account', 'cpa', 'json'];
const GROUP_COLOR_PRESETS = ['#3b82f6', '#10b981', '#8b5cf6', '#f59e0b', '#ec4899', '#64748b'];
const PRESERVED_EXPORT_KEYS = new Set(['format', 'platform', 'planType', 'plan', 'source']);

function mergeTagTokens(existing: readonly string[], raw: string): string[] {
  const pieces = raw.split(/[,，]/).map((s) => s.trim().replace(/^#+/, '')).filter(Boolean);
  if (pieces.length === 0) return [...existing];
  const seen = new Set(existing.map((item) => item.toLowerCase()));
  const next = [...existing];
  for (const piece of pieces) {
    const key = piece.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      next.push(piece);
    }
  }
  return next;
}

export function AddAccountDialog({
  platform, status, platforms, onPlatformChange, initialTab = 'local', remoteCpaActive = false, onClose, onImported,
}: {
  platform: SwitchPlatformId; status: PlatformRuntimeStatus; platforms?: PlatformRuntimeStatus[];
  onPlatformChange?: (next: SwitchPlatformId) => void; initialTab?: AddTab; remoteCpaActive?: boolean;
  onClose: () => void; onImported: (message: string) => void;
}) {
  const { t } = useI18n();
  const mask = usePrivacyMask();
  const [tab, setTab] = useState<AddTab>(initialTab);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [accountEmail, setAccountEmail] = useState('');
  const [accountPassword, setAccountPassword] = useState('');
  const [accountTotp, setAccountTotp] = useState('');
  const [accountProxy, setAccountProxy] = useState('');
  const [accountMode, setAccountMode] = useState<AddAccountMode>('single');
  const [accountBatchText, setAccountBatchText] = useState('');
  const [cpaCandidates, setCpaCandidates] = useState<CpaImportCandidate[]>([]);
  const [cpaLoading, setCpaLoading] = useState(false);
  const [selectedPaths, setSelectedPaths] = useState<Set<string>>(() => new Set());
  const [jsonText, setJsonText] = useState('');
  const jsonInput = useRef<HTMLInputElement>(null);
  const loadJsonFiles = (contents: string[]) => {
    if (!contents.length) return;
    try {
      const accounts = contents.flatMap(content => {
        const parsed = JSON.parse(content.replace(/^\uFEFF/, ''));
        return Array.isArray(parsed?.accounts) ? parsed.accounts : [parsed].flat();
      });
      setJsonText(JSON.stringify(accounts, null, 2));
    } catch { setError(t('credentialEntry.failed')); }
  };

  const tabItems: TabItem<AddTab>[] = ADD_TABS.map((value) => ({
    value, id: `as-add-tab-${value}`, panelId: `as-add-panel-${value}`, label: t(`accountSwitch.addDialog.tab.${value}`),
  }));

  const runBusy = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const cpaReqRef = useRef(0);
  const loadCpaPreview = async () => {
    const reqId = ++cpaReqRef.current;
    setCpaLoading(true);
    setError(null);
    try {
      const items = await accountSwitchApi.previewCpaOauth(status.supportsCpaImport ? platform : undefined);
      if (reqId !== cpaReqRef.current) return;
      setCpaCandidates(items);
      setSelectedPaths(new Set(items.map((item) => item.filePath)));
    } catch (err) {
      if (reqId === cpaReqRef.current) setError(errorText(err));
    } finally {
      if (reqId === cpaReqRef.current) setCpaLoading(false);
    }
  };

  useEffect(() => {
    if (tab === 'cpa') void loadCpaPreview();
    return () => { cpaReqRef.current += 1; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab, platform]);

  const handleSelectPlatform = (nextPlatform: SwitchPlatformId) => {
    if (nextPlatform === platform || !onPlatformChange) return;
    setError(null);
    onPlatformChange(nextPlatform);
  };

  return (
    <Dialog
      title={t('accountSwitch.addDialog.title', { platform: status.displayName })}
      className="config-dialog account-switch-dialog"
      onClose={onClose}
      dismissOnBackdrop
    >
      <div className="as-dialog-body">
        {platforms && platforms.length > 1 && onPlatformChange ? (
          <label className="as-dialog-platform-row">
            <span>{t('accountSwitch.addDialog.platformLabel')}</span>
            <Select className="as-dialog-platform-select" value={platform} onChange={(e) => handleSelectPlatform(e.target.value as SwitchPlatformId)} aria-label={t('accountSwitch.addDialog.platformLabel')}>
              {platforms.map((item) => <option key={item.platform} value={item.platform}>{item.displayName}</option>)}
            </Select>
          </label>
        ) : null}

        <Tabs items={tabItems} value={tab} onChange={setTab} variant="segmented" />

        {error ? (
          <div className="as-inline-error" role="alert"><ShieldAlert size={15} aria-hidden="true" /><span>{error}</span></div>
        ) : null}

        {tab === 'local' ? (
          <div id="as-add-panel-local" role="tabpanel" className="as-tab-panel">
            <p className="as-dialog-hint">{t('accountSwitch.addDialog.localHint', { platform: status.displayName })}</p>
            {status.localCredential.detected ? (
              <div className="as-local-preview-box">
                <KeyRound size={16} aria-hidden="true" />
                <div>
                  <strong>{mask.text(status.localCredential.label ?? status.displayName)}</strong>
                  <span>
                    {status.localCredential.email
                      ? mask.text(status.localCredential.email)
                      : status.localCredential.accountId
                        ? mask.identifier(status.localCredential.accountId)
                        : status.displayName}
                  </span>
                </div>
              </div>
            ) : null}
            <div className="as-dialog-panel-actions">
              <BusyButton
                busy={busy}
                spinnerSize={15}
                icon={<Download size={15} aria-hidden="true" />}
                label={t('accountSwitch.actions.importLocal')}
                onClick={() => void runBusy(async () => {
                  const account = await accountSwitchApi.importLocal(platform);
                  onImported(t('accountSwitch.msg.importedLocal', { label: mask.text(account.label) }));
                  onClose();
                })}
              />
            </div>
          </div>
        ) : null}

        {tab === 'account' ? (
          <div id="as-add-panel-account" role="tabpanel" className="as-tab-panel">
            {platform !== 'codex' ? (
              <p className="as-dialog-hint">{t('accountSwitch.addDialog.accountUnsupported', { platform: status.displayName })}</p>
            ) : (
              <div className="as-account-form">
                <p className="as-dialog-hint">{t('accountSwitch.addDialog.accountHint')}</p>
                <div className="as-account-mode">
                  <button type="button" className={accountMode === 'single' ? 'is-active' : ''} onClick={() => setAccountMode('single')}>{t('credentialEntry.accountSingle')}</button>
                  <button type="button" className={accountMode === 'batch' ? 'is-active' : ''} onClick={() => setAccountMode('batch')}>{t('credentialEntry.accountBatch')}</button>
                </div>
                {accountMode === 'batch' ? (
                  <textarea className="as-account-batch" autoComplete="off" spellCheck={false} rows={7} disabled={busy}
                    placeholder={t('credentialEntry.accountBatchPlaceholder')}
                    value={accountBatchText} onChange={(event) => setAccountBatchText(event.currentTarget.value)} />
                ) : (
                  <>
                    <label><span>{t('credentialEntry.accountEmail')}</span><input type="email" autoComplete="username" value={accountEmail} onChange={(event) => setAccountEmail(event.currentTarget.value)} disabled={busy} /></label>
                    <label><span>{t('credentialEntry.accountPassword')}</span><input type="password" autoComplete="current-password" value={accountPassword} onChange={(event) => setAccountPassword(event.currentTarget.value)} disabled={busy} /></label>
                    <label><span>{t('credentialEntry.accountTotp')}</span><input type="password" autoComplete="one-time-code" spellCheck={false} value={accountTotp} onChange={(event) => setAccountTotp(event.currentTarget.value)} disabled={busy} /></label>
                    <label><span>{t('credentialEntry.accountProxy')}</span><input type="text" spellCheck={false} placeholder={t('credentialEntry.accountProxyPlaceholder')} value={accountProxy} onChange={(event) => setAccountProxy(event.currentTarget.value)} disabled={busy} /></label>
                  </>
                )}
                <div className="as-dialog-panel-actions">
                  <BusyButton
                    busy={busy}
                    disabled={accountMode === 'batch' ? !accountBatchText.trim() : !accountEmail.trim() || !accountPassword}
                    icon={<KeyRound size={15} aria-hidden="true" />}
                    label={t(accountMode === 'batch' ? 'credentialEntry.accountBatchSubmit' : 'accountSwitch.addDialog.accountImport')}
                    onClick={() => void runBusy(async () => {
                      const inputs = accountMode === 'batch'
                        ? parseCodexAccountLines(accountBatchText)
                        : [{ email: accountEmail.trim(), password: accountPassword, totpSecret: accountTotp.trim(), proxy: accountProxy.trim() || undefined }];
                      if (!inputs.length) throw new Error(t('credentialEntry.accountEmpty'));
                      const batch = await accountSwitchApi.importCodexAccounts(inputs);
                      if (batch.errors.length > 0 && batch.imported === 0 && batch.updated === 0) {
                        setError(batch.errors.join('; '));
                        return;
                      }
                      onImported(t('accountSwitch.msg.importedBatch', { imported: batch.imported, updated: batch.updated }));
                      onClose();
                    })}
                  />
                </div>
              </div>
            )}
          </div>
        ) : null}

        {tab === 'cpa' ? (
          <div id="as-add-panel-cpa" role="tabpanel" className="as-tab-panel">
            <div className="as-cpa-toolbar">
              <button type="button" className="secondary-button" disabled={cpaLoading} onClick={() => void loadCpaPreview()}>
                <RefreshCw size={14} className={cpaLoading ? 'spin' : ''} aria-hidden="true" /><span>{t('accountSwitch.addDialog.cpaScan')}</span>
              </button>
            </div>
            {cpaCandidates.length === 0 ? (
              <p className="as-dialog-hint">{t('accountSwitch.addDialog.cpaEmpty')}</p>
            ) : (
              <div className="as-cpa-list">
                {cpaCandidates.map((item) => (
                  <label key={item.filePath} className="as-cpa-row">
                    <Checkbox checked={selectedPaths.has(item.filePath)} onChange={() => setSelectedPaths((prev) => toggleSetValue(prev, item.filePath))} />
                    <div className="as-cpa-row-meta"><strong>{mask.text(item.label)}</strong><span>{item.fileName}</span></div>
                    <span className={`as-pill ${item.action === 'update' ? 'as-pill-muted' : 'as-pill-accent'}`}>
                      {t(item.action === 'update' ? 'accountSwitch.addDialog.cpaActionUpdate' : 'accountSwitch.addDialog.cpaActionImport')}
                    </span>
                  </label>
                ))}
              </div>
            )}
            <div className="as-dialog-panel-actions">
              <BusyButton
                busy={busy}
                disabled={selectedPaths.size === 0 && !remoteCpaActive}
                icon={<Download size={14} aria-hidden="true" />}
                label={t('accountSwitch.addDialog.cpaImportSelected', { count: selectedPaths.size })}
                onClick={() => void runBusy(async () => {
                  const entries = cpaCandidates.length > 0
                    ? cpaCandidates.filter((c) => selectedPaths.has(c.filePath)).map(({ filePath, fileName, platform: plat }) => ({ filePath, fileName, platform: plat }))
                    : remoteCpaActive
                      ? await accountSwitchApi.fetchRemoteCpaSelections(status.supportsCpaImport ? platform : undefined)
                      : null;
                  if (!entries) return;
                  const batch = await accountSwitchApi.importCpaOauth(entries);
                  onImported(t('accountSwitch.msg.importedBatch', { imported: batch.imported, updated: batch.updated }));
                  onClose();
                })}
              />
            </div>
          </div>
        ) : null}

        {tab === 'json' ? (
          <div id="as-add-panel-json" role="tabpanel" className="as-tab-panel">
            <textarea className="as-json-textarea" rows={8} spellCheck={false} value={jsonText} onChange={(e) => setJsonText(e.target.value)} placeholder={t('accountSwitch.addDialog.jsonPlaceholder')} />
            <input ref={jsonInput} type="file" multiple hidden accept=".json,application/json" onChange={event => {
              const files = Array.from(event.currentTarget.files ?? []); event.currentTarget.value = '';
              void runBusy(async () => {
                if (files.length > 100 || files.some(file => file.size > 4 * 1024 * 1024)) throw new Error(t('credentialEntry.failed'));
                loadJsonFiles(await Promise.all(files.map(file => file.text())));
              });
            }} />
            <div className="as-dialog-panel-actions">
              <button type="button" className="secondary-button" disabled={busy} onClick={() => {
                if (!isTauri()) { jsonInput.current?.click(); return; }
                void runBusy(async () => {
                  const paths = await openMany({ title: t('credentialEntry.files'), filters: [{ name: 'JSON', extensions: ['json'] }] });
                  if (paths.length) loadJsonFiles((await managementApi.readAuthImportFiles(paths)).map(file => file.content));
                });
              }}>{t('credentialEntry.files')}</button>
              <BusyButton
                busy={busy}
                disabled={!jsonText.trim()}
                label={t('accountSwitch.addDialog.jsonImport')}
                onClick={() => {
                  if (!jsonText.trim()) return;
                  void runBusy(async () => {
                    const batch = await accountSwitchApi.importJson(platform, jsonText);
                    if (batch.errors.length > 0 && batch.imported === 0 && batch.updated === 0) return setError(batch.errors.join('; '));
                    onImported(t('accountSwitch.msg.importedBatch', { imported: batch.imported, updated: batch.updated }));
                    onClose();
                  });
                }}
              />
            </div>
          </div>
        ) : null}
      </div>
    </Dialog>
  );
}

export function SwitchAccountDialog({
  status, account, initialOptions, busy, onClose, onConfirm,
}: {
  status: PlatformRuntimeStatus; account: AccountSummary; initialOptions?: Partial<SwitchAccountOptions>;
  busy: boolean; onClose: () => void; onConfirm: (options: SwitchAccountOptions) => void;
}) {
  const { t } = useI18n();
  const mask = usePrivacyMask();
  const proxyActive = isProxyMode(status.proxy.mode);
  const [opts, setOpts] = useState<SwitchAccountOptions>(() => ({
    decoupleCpaProxy: initialOptions?.decoupleCpaProxy ?? proxyActive,
    refreshBeforeSwitch: initialOptions?.refreshBeforeSwitch ?? account.hasRefreshToken,
    restartClient: initialOptions?.restartClient ?? (status.supportsClientRestart && status.running),
    syncTargets: initialOptions?.syncTargets ?? status.syncTargets.filter((item) => item.installed).map((item) => item.id),
  }));

  const optionRow = (key: 'decoupleCpaProxy' | 'refreshBeforeSwitch' | 'restartClient', label: string, hint?: string, highlight = false) => (
    <div className={cx('as-option-row', highlight && 'as-option-highlight')}>
      <div><strong>{label}</strong>{hint ? <p>{hint}</p> : null}</div>
      <Switch checked={opts[key]} onChange={(e) => setOpts((p) => ({ ...p, [key]: e.target.checked }))} aria-label={label} />
    </div>
  );

  return (
    <Dialog
      title={t('accountSwitch.switchDialog.title', { platform: status.displayName })}
      className="config-dialog account-switch-dialog"
      onClose={busy ? undefined : onClose}
      closeDisabled={busy}
      dismissOnBackdrop={!busy}
      actions={<SwitchDialogActions busy={busy} onCancel={onClose} confirmLabel={t(busy ? 'accountSwitch.actions.switching' : 'accountSwitch.switchDialog.confirm')} onConfirm={() => onConfirm(opts)} t={t} />}
    >
      <div className="as-dialog-body">
        <div className="as-switch-target-box">
          <strong>{t('accountSwitch.switchDialog.target', { label: mask.text(account.label) })}</strong>
          {account.email ? <span>{mask.text(account.email)}</span> : null}
        </div>
        {proxyActive ? optionRow('decoupleCpaProxy', t('accountSwitch.switchDialog.decoupleLabel'), t('accountSwitch.switchDialog.decoupleHint'), true) : null}
        {account.hasRefreshToken ? optionRow('refreshBeforeSwitch', t('accountSwitch.switchDialog.refreshLabel')) : null}
        <SyncTargetsChecklist targets={status.syncTargets} activeIds={opts.syncTargets} onToggle={(id) => setOpts((p) => ({ ...p, syncTargets: toggleListValue(p.syncTargets, id) }))} variant="dialog" t={t} />
        {status.supportsClientRestart
          ? optionRow('restartClient', t('accountSwitch.switchDialog.restartLabel', { platform: status.displayName }), status.running ? t('accountSwitch.switchDialog.restartRunningHint') : undefined)
          : null}
      </div>
    </Dialog>
  );
}

export function EditAccountMetaDialog({
  account, groups, availableTags = [], onClose, onSave,
}: {
  account: AccountSummary; groups: AccountGroup[]; availableTags?: string[]; onClose: () => void;
  onSave: (patch: { label: string; groupId: string | null; tags: string[]; notes: string | null }) => Promise<void>;
}) {
  const { t } = useI18n();
  const [label, setLabel] = useState(account.label);
  const [groupId, setGroupId] = useState(account.groupId ?? '');
  const [tags, setTags] = useState<string[]>(() => [...account.tags]);
  const [tagDraft, setTagDraft] = useState('');
  const [notes, setNotes] = useState(account.notes ?? '');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const suggestedTags = useMemo(() => {
    const existing = new Set(tags.map((item) => item.toLowerCase()));
    return availableTags.filter((tag) => !existing.has(tag.toLowerCase()));
  }, [availableTags, tags]);

  const addTagsFromText = (raw: string) => {
    setTags((prev) => mergeTagTokens(prev, raw));
    setTagDraft('');
  };

  return (
    <Dialog
      as="form"
      title={t('accountSwitch.metaDialog.title')}
      className="config-dialog account-switch-dialog"
      onClose={onClose}
      dismissOnBackdrop
      onSubmit={(e) => {
        e.preventDefault();
        setBusy(true);
        setError(null);
        void onSave({ label: label.trim() || account.label, groupId: groupId || null, tags: mergeTagTokens(tags, tagDraft), notes: notes.trim() || null })
          .then(onClose)
          .catch((err) => setError(errorText(err)))
          .finally(() => setBusy(false));
      }}
      actions={
        <>
          <button type="button" className="secondary-button" onClick={onClose}>{t('common.cancel')}</button>
          <button type="submit" className="primary-button" disabled={busy}>{t('common.save')}</button>
        </>
      }
    >
      <div className="as-dialog-body as-form-grid">
        {error ? <div className="as-inline-error" role="alert">{error}</div> : null}
        <label className="as-field">
          <span>{t('accountSwitch.metaDialog.label')}</span>
          <input type="text" value={label} onChange={(e) => setLabel(e.target.value)} required />
        </label>
        <label className="as-field">
          <span>{t('accountSwitch.metaDialog.group')}</span>
          <Select value={groupId} onChange={(e) => setGroupId(e.target.value)}>
            <option value="">{t('accountSwitch.filter.ungrouped')}</option>
            {groups.map((group) => <option key={group.id} value={group.id}>{group.name}</option>)}
          </Select>
        </label>
        <div className="as-field">
          <span>{t('accountSwitch.metaDialog.tags')}</span>
          {tags.length > 0 ? (
            <div className="as-tag-chip-list">
              {tags.map((tag) => (
                <span key={tag} className="as-tag-chip">
                  <Tag size={11} aria-hidden="true" /><span>{tag}</span>
                  <button type="button" aria-label={`${t('accountSwitch.actions.delete')} ${tag}`} onClick={() => setTags((p) => p.filter((item) => item !== tag))}>
                    <X size={11} aria-hidden="true" />
                  </button>
                </span>
              ))}
            </div>
          ) : null}
          <div className="as-tag-input-row">
            <input
              type="text"
              value={tagDraft}
              onChange={(e) => setTagDraft(e.target.value)}
              placeholder={t('accountSwitch.metaDialog.tagPlaceholder')}
              onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); addTagsFromText(tagDraft); } }}
            />
            <button type="button" className="secondary-button" disabled={!tagDraft.trim()} onClick={() => addTagsFromText(tagDraft)}>
              <Plus size={13} aria-hidden="true" /><span>{t('accountSwitch.metaDialog.tagAdd')}</span>
            </button>
          </div>
          {suggestedTags.length > 0 ? (
            <div className="as-tag-suggestions">
              <small>{t('accountSwitch.metaDialog.tagSuggestions')}</small>
              <div className="as-tag-suggestion-list">
                {suggestedTags.map((tag) => (
                  <button key={tag} type="button" className="as-tag-suggest-btn" onClick={() => addTagsFromText(tag)}>
                    <Plus size={10} aria-hidden="true" /><span>{tag}</span>
                  </button>
                ))}
              </div>
            </div>
          ) : null}
        </div>
        <label className="as-field">
          <span>{t('accountSwitch.metaDialog.notes')}</span>
          <textarea rows={3} value={notes} onChange={(e) => setNotes(e.target.value)} />
        </label>
      </div>
    </Dialog>
  );
}

export function ManageGroupsDialog({
  groups, groupCounts = {}, onClose, onChanged,
}: {
  groups: AccountGroup[]; groupCounts?: Record<string, number>; onClose: () => void; onChanged: (next: AccountGroup[]) => void;
}) {
  const { t } = useI18n();
  const [newName, setNewName] = useState('');
  const [newColor, setNewColor] = useState(GROUP_COLOR_PRESETS[0]);
  const [renamingId, setRenamingId] = useState<string | null>(null);
  const [renameValue, setRenameValue] = useState('');
  const [deleteConfirmId, setDeleteConfirmId] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const runGroupAction = async (action: GroupAction, after?: () => void) => {
    setBusy(true);
    setError(null);
    try {
      const next = await accountSwitchApi.manageGroups(action);
      after?.();
      onChanged(next);
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const handleMove = (index: number, delta: -1 | 1) => {
    const targetIdx = index + delta;
    if (targetIdx < 0 || targetIdx >= groups.length) return;
    const ids = groups.map((g) => g.id);
    const [moved] = ids.splice(index, 1);
    ids.splice(targetIdx, 0, moved);
    void runGroupAction({ action: 'reorder', order: ids });
  };

  const handleRenameConfirm = (id: string) => {
    const trimmed = renameValue.trim();
    if (!trimmed) return setRenamingId(null);
    void runGroupAction({ action: 'rename', id, name: trimmed }, () => setRenamingId(null));
  };

  return (
    <Dialog title={t('accountSwitch.groupDialog.title')} className="config-dialog account-switch-dialog" onClose={onClose} dismissOnBackdrop>
      <div className="as-dialog-body">
        {error ? <div className="as-inline-error" role="alert">{error}</div> : null}
        <form
          className="as-group-create-box"
          onSubmit={(e) => {
            e.preventDefault();
            if (!newName.trim()) return;
            void runGroupAction({ action: 'create', name: newName.trim(), color: newColor }, () => setNewName(''));
          }}
        >
          <div className="as-group-add-row">
            <input type="text" value={newName} onChange={(e) => setNewName(e.target.value)} placeholder={t('accountSwitch.groupDialog.newPlaceholder')} />
            <button type="submit" className="primary-button" disabled={busy || !newName.trim()}>
              <Plus size={14} aria-hidden="true" /><span>{t('accountSwitch.groupDialog.add')}</span>
            </button>
          </div>
          <div className="as-color-swatches" role="radiogroup">
            {GROUP_COLOR_PRESETS.map((color) => (
              <button key={color} type="button" className={cx('as-color-dot', newColor === color && 'is-selected')} style={{ background: color }} aria-label={color} onClick={() => setNewColor(color)} />
            ))}
          </div>
        </form>

        {groups.length === 0 ? (
          <p className="as-dialog-hint">{t('accountSwitch.groupDialog.empty')}</p>
        ) : (
          <ul className="as-group-list">
            {groups.map((group, index) => (
              <li key={group.id}>
                <i className="fd-gdot" style={{ background: group.color ?? '#64748b' }} />
                {renamingId === group.id ? (
                  <div className="as-group-rename-row">
                    <input
                      type="text"
                      value={renameValue}
                      autoFocus
                      onChange={(e) => setRenameValue(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') { e.preventDefault(); handleRenameConfirm(group.id); }
                        else if (e.key === 'Escape') { e.stopPropagation(); setRenamingId(null); }
                      }}
                    />
                    <button type="button" className="fd-card-icon" disabled={busy} title={t('common.save')} onClick={() => handleRenameConfirm(group.id)}><Check size={14} aria-hidden="true" /></button>
                    <button type="button" className="fd-card-icon" disabled={busy} title={t('common.cancel')} onClick={() => setRenamingId(null)}><X size={14} aria-hidden="true" /></button>
                  </div>
                ) : (
                  <>
                    <span className="as-group-name">{group.name}<em>{groupCounts[group.id] ?? 0}</em></span>
                    {deleteConfirmId === group.id ? (
                      <div className="as-group-del-confirm">
                        <span>{t('accountSwitch.groupDialog.confirmDelete')}</span>
                        <button type="button" className="as-mini-danger" disabled={busy} onClick={() => void runGroupAction({ action: 'delete', id: group.id }, () => setDeleteConfirmId(null))}>{t('accountSwitch.actions.delete')}</button>
                        <button type="button" className="as-mini-cancel" disabled={busy} onClick={() => setDeleteConfirmId(null)}>{t('common.cancel')}</button>
                      </div>
                    ) : (
                      <div className="as-group-item-actions">
                        {(
                          [
                            ['up', 'accountSwitch.groupDialog.moveUp', index === 0, false, <ChevronUp size={14} aria-hidden="true" />, () => handleMove(index, -1)],
                            ['down', 'accountSwitch.groupDialog.moveDown', index === groups.length - 1, false, <ChevronDown size={14} aria-hidden="true" />, () => handleMove(index, 1)],
                            ['rename', 'accountSwitch.groupDialog.rename', false, false, <Pencil size={13} aria-hidden="true" />, () => { setDeleteConfirmId(null); setRenamingId(group.id); setRenameValue(group.name); }],
                            ['delete', 'accountSwitch.actions.delete', false, true, <Trash2 size={13} aria-hidden="true" />, () => { setRenamingId(null); setDeleteConfirmId(group.id); }],
                          ] as const
                        ).map(([key, labelKey, disabled, danger, icon, onClick]) => {
                          const lbl = t(labelKey);
                          return (
                            <button key={key} type="button" className={cx('fd-card-icon', danger && 'is-danger')} disabled={busy || disabled} title={lbl} aria-label={lbl} onClick={onClick}>
                              {icon}
                            </button>
                          );
                        })}
                      </div>
                    )}
                  </>
                )}
              </li>
            ))}
          </ul>
        )}
      </div>
    </Dialog>
  );
}

export function DeleteConfirmDialog({
  accounts, busy, onClose, onConfirm,
}: {
  accounts: AccountSummary[]; busy: boolean; onClose: () => void; onConfirm: () => void;
}) {
  const { t } = useI18n();
  const mask = usePrivacyMask();
  const preview = accounts.slice(0, 5);
  const extraCount = Math.max(0, accounts.length - preview.length);
  return (
    <Dialog
      title={t('accountSwitch.deleteDialog.title')}
      className="config-dialog account-switch-dialog as-confirm-dialog"
      onClose={busy ? undefined : onClose}
      closeDisabled={busy}
      dismissOnBackdrop={!busy}
      actions={<SwitchDialogActions busy={busy} onCancel={onClose} confirmLabel={t('accountSwitch.deleteDialog.confirm')} confirmClass="as-danger-button" confirmIcon={<Trash2 size={14} aria-hidden="true" />} onConfirm={onConfirm} autoFocusConfirm t={t} />}
    >
      <div className="as-dialog-body">
        <div className="as-confirm-lead">
          <AlertTriangle size={18} className="as-confirm-icon" aria-hidden="true" />
          <p className="as-dialog-hint">{accounts.length === 1 ? t('accountSwitch.deleteDialog.singleDesc') : t('accountSwitch.deleteDialog.batchDesc', { count: accounts.length })}</p>
        </div>
        <ul className="as-confirm-list">
          {preview.map((acc) => <li key={acc.id}><strong>{mask.text(acc.label)}</strong>{acc.planType ? <span>{acc.planType}</span> : null}</li>)}
          {extraCount > 0 ? <li className="as-confirm-more">{t('accountSwitch.deleteDialog.more', { count: extraCount })}</li> : null}
        </ul>
      </div>
    </Dialog>
  );
}

export function AssignGroupDialog({
  selectedCount, groups, busy, onClose, onApply, onCreateAndApply,
}: {
  selectedCount: number; groups: AccountGroup[]; busy: boolean; onClose: () => void;
  onApply: (groupId: string | null) => Promise<void>; onCreateAndApply: (name: string) => Promise<void>;
}) {
  const { t } = useI18n();
  const [chosenId, setChosenId] = useState(groups[0]?.id ?? '');
  const [newGroupName, setNewGroupName] = useState('');
  const options = [{ id: '', name: t('accountSwitch.filter.ungrouped'), color: null }, ...groups];
  return (
    <Dialog
      as="form"
      title={t('accountSwitch.assignGroup.title', { count: selectedCount })}
      className="config-dialog account-switch-dialog"
      onClose={busy ? undefined : onClose}
      closeDisabled={busy}
      dismissOnBackdrop={!busy}
      onSubmit={(e) => { e.preventDefault(); void (newGroupName.trim() ? onCreateAndApply(newGroupName.trim()) : onApply(chosenId || null)); }}
      actions={<SwitchDialogActions busy={busy} onCancel={onClose} confirmLabel={t('accountSwitch.assignGroup.confirm')} confirmType="submit" t={t} />}
    >
      <div className="as-dialog-body as-form-grid">
        <div className="as-field">
          <span>{t('accountSwitch.assignGroup.pickExisting')}</span>
          <div className="as-assign-radio-list">
            {options.map((group) => {
              const selected = !newGroupName.trim() && chosenId === group.id;
              return (
                <label key={group.id || '__ungrouped__'} className={cx('as-assign-option', selected && 'is-selected')}>
                  <input type="radio" name="assign-group" checked={selected} onChange={() => { setNewGroupName(''); setChosenId(group.id); }} />
                  {group.color ? <i className="fd-gdot" style={{ background: group.color }} /> : null}
                  <span>{group.name}</span>
                </label>
              );
            })}
          </div>
        </div>
        <label className="as-field">
          <span>{t('accountSwitch.assignGroup.createAndAssign')}</span>
          <input type="text" value={newGroupName} onChange={(e) => setNewGroupName(e.target.value)} placeholder={t('accountSwitch.groupDialog.newPlaceholder')} />
        </label>
      </div>
    </Dialog>
  );
}

function maskExportValue(value: unknown): unknown {
  if (typeof value === 'string') {
    if (value.length <= 2) return '*'.repeat(value.length);
    return value.length <= 6 ? `${value[0]}***${value[value.length - 1]}` : `${value.slice(0, 2)}***${value.slice(-2)}`;
  }
  if (Array.isArray(value)) return value.map(maskExportValue);
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>).map(([k, v]) => [k, PRESERVED_EXPORT_KEYS.has(k) ? v : maskExportValue(v)]),
    );
  }
  return value;
}

export function ExportJsonDialog({
  platformName, filePrefix, jsonContent, onClose,
}: {
  platformName: string; filePrefix: string; jsonContent: string; onClose: () => void;
}) {
  const { t } = useI18n();
  const [masked, setMasked] = useState(true);
  const [copied, setCopied] = useState(false);

  const previewText = useMemo(() => {
    if (!masked) return jsonContent;
    try {
      return JSON.stringify(maskExportValue(JSON.parse(jsonContent)), null, 2);
    } catch {
      return jsonContent.replace(/[^\s]/g, '*');
    }
  }, [jsonContent, masked]);

  const handleDownload = () => {
    const url = URL.createObjectURL(new Blob([jsonContent], { type: 'application/json;charset=utf-8' }));
    const link = Object.assign(document.createElement('a'), { href: url, download: `${filePrefix}-accounts-${new Date().toISOString().slice(0, 10)}.json` });
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <Dialog
      title={t('accountSwitch.exportDialog.title', { platform: platformName })}
      className="config-dialog account-switch-dialog as-export-dialog"
      onClose={onClose}
      dismissOnBackdrop
      actions={<button type="button" className="secondary-button" onClick={onClose}>{t('common.close')}</button>}
    >
      <div className="as-dialog-body">
        <p className="as-dialog-hint">{t('accountSwitch.exportDialog.hint')}</p>
        <div className="as-export-toolbar">
          <button type="button" className="secondary-button compact-button" onClick={() => setMasked((p) => !p)}>
            {masked ? <Eye size={14} aria-hidden="true" /> : <EyeOff size={14} aria-hidden="true" />}
            <span>{t(masked ? 'accountSwitch.exportDialog.unmask' : 'accountSwitch.exportDialog.mask')}</span>
          </button>
          <button
            type="button"
            className="secondary-button compact-button"
            onClick={() => void copyTextToClipboard(jsonContent).then(() => { setCopied(true); window.setTimeout(() => setCopied(false), 1800); }).catch(() => undefined)}
          >
            {copied ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
            <span>{t(copied ? 'accountSwitch.actions.copied' : 'accountSwitch.exportDialog.copy')}</span>
          </button>
          <button type="button" className="primary-button compact-button" onClick={handleDownload}>
            <Download size={14} aria-hidden="true" /><span>{t('accountSwitch.exportDialog.download')}</span>
          </button>
        </div>
        <textarea className="as-json-textarea as-export-preview" rows={12} readOnly spellCheck={false} value={previewText} />
      </div>
    </Dialog>
  );
}
