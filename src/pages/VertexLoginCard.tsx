import { Notice } from '../components/Notice';
import { useRef, useState } from 'react';
import { Check, LoaderCircle, Upload, X } from 'lucide-react';
import vertexIcon from '../assets/icons/vertex.svg';
import { useI18n } from '../i18n';
import { usePrivacyMask } from '../privacy';
import { importVertexCredential, type VertexImportResult } from '../services/vertexImport';
import { Dialog } from '../components/Dialog';
import './VertexLoginCard.css';

export function VertexLoginCard() {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);

  return (
    <>
      <section className="panel surface-panel oauth-card vertex-login-card">
        <div className="oauth-card-head">
          <div className="provider-title-row">
            <div className="oauth-provider-icon">
              <img src={vertexIcon} alt="" className="provider-logo" />
            </div>
            <div className="oauth-provider-meta">
              <h2 title={t('oauth.vertex.title')}>{t('oauth.vertex.title')}</h2>
              <span className="oauth-provider-subtitle" title={t('oauth.vertex.cardHint')}>
                {t('oauth.vertex.cardHint')}
              </span>
            </div>
          </div>
          <div className="button-row management-card-actions">
            <button type="button" className="primary-button compact-button" aria-haspopup="dialog" onClick={() => setOpen(true)}>
              <Upload size={15} aria-hidden="true" />{t('oauth.vertex.cardAction')}
            </button>
          </div>
        </div>
      </section>
      {open ? <VertexImportDialog onClose={() => setOpen(false)} /> : null}
    </>
  );
}

function VertexImportDialog({ onClose }: { onClose: () => void }) {
  const { t } = useI18n();
  const privacy = usePrivacyMask();
  const [files, setFiles] = useState<File[]>([]);
  const [pasted, setPasted] = useState('');
  const [location, setLocation] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<VertexImportResult | null>(null);
  const busy = useRef(false);
  const fileInput = useRef<HTMLInputElement>(null);
  const chooseFile = useRef<HTMLButtonElement>(null);

  const importCredential = async () => {
    if (busy.current) return;
    setError('');
    setResult(null);
    const selected = pasted.trim() ? [new File([pasted], 'vertex.json', { type: 'application/json' })] : files;
    if (!selected.length) { setError(t('oauth.vertex.fileRequired')); return; }
    busy.current = true;
    setLoading(true);
    try {
      if (selected.length > 100 || selected.some(item => item.size > 4 * 1024 * 1024)) throw new Error(t('credentialEntry.failed'));
      let saved = 0;
      for (const item of selected) {
        try { setResult(await importVertexCredential(item, location)); saved++; }
        catch { continue; }
      }
      if (saved !== selected.length) setError(t('credentialEntry.partial', { saved, failed: selected.length - saved }));
      else { setFiles([]); setPasted(''); }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      busy.current = false;
      setLoading(false);
    }
  };

  return (
    <Dialog className="config-dialog vertex-import-dialog" labelledBy="vertex-import-title" describedBy="vertex-import-description"
      busy={loading} tabIndex={-1} onClose={onClose} closeDisabled={loading} dismissOnBackdrop initialFocusRef={chooseFile}>
      <div className="config-dialog-heading">
        <div className="vertex-import-heading">
          <img src={vertexIcon} alt="" className="provider-logo" />
          <h2 id="vertex-import-title">{t('oauth.vertex.import')}</h2>
        </div>
        <button type="button" className="icon-button quiet" disabled={loading} onClick={onClose}
          aria-label={t('common.close')}><X size={18} aria-hidden="true" /></button>
      </div>
      <form className="vertex-import-form" onSubmit={event => { event.preventDefault(); void importCredential(); }}>
      <div className="vertex-import-body">
        <p id="vertex-import-description" className="oauth-hint">{t('oauth.vertex.description')}</p>
        <div className="vertex-login-field">
          <span>{t('oauth.vertex.file')}</span>
          <div className="vertex-file-picker">
            <button ref={chooseFile} type="button" className="secondary-button compact-button" disabled={loading}
              onClick={() => fileInput.current?.click()}><Upload size={16} aria-hidden="true" />{t('oauth.vertex.chooseFile')}</button>
            <span>{files.length > 1 ? `${files.length} JSON` : files[0]?.name || t('oauth.vertex.noFile')}</span>
          </div>
          <input ref={fileInput} type="file" multiple accept=".json,application/json" disabled={loading}
            hidden aria-label={t('oauth.vertex.file')}
            onChange={event => { setFiles(Array.from(event.currentTarget.files ?? [])); event.currentTarget.value = ''; setPasted(''); setError(''); setResult(null); }} />
          <textarea rows={3} disabled={loading} spellCheck={false} placeholder={t('credentialEntry.paste')} value={pasted} onChange={event => { setFiles([]); setPasted(event.target.value); setResult(null); }} />
        </div>
        <label className="vertex-login-field">
          <span>{t('oauth.vertex.location')}</span>
          <input value={location} disabled={loading} placeholder={t('oauth.vertex.locationPlaceholder')}
            onChange={event => { setLocation(event.currentTarget.value); setError(''); setResult(null); }} />
          <small>{t('oauth.vertex.locationHint')}</small>
        </label>
        {error ? <Notice tone="error" variant="text">{privacy.text(error)}</Notice> : null}
        {result ? <div role="status" className="vertex-login-result surface-sunken">
          <p><Check size={16} aria-hidden="true" />{t('oauth.vertex.success')}</p>
          <dl>
            <dt>{t('oauth.vertex.project')}</dt><dd>{privacy.identifier(result.projectId)}</dd>
            <dt>{t('oauth.vertex.email')}</dt><dd>{privacy.identifier(result.email)}</dd>
            <dt>{t('oauth.vertex.location')}</dt><dd>{result.location}</dd>
            <dt>{t('oauth.vertex.authFile')}</dt><dd>{privacy.text(result.authFile, [result.projectId, result.email])}</dd>
          </dl>
        </div> : null}
      </div>
      <div className="vertex-import-actions">
        <button type="button" className="secondary-button" disabled={loading} onClick={onClose}>
          {t(result ? 'common.close' : 'common.cancel')}
        </button>
        <button type="submit" className="primary-button" disabled={loading}>
          {loading ? <LoaderCircle size={16} className="spin" aria-hidden="true" /> : <Upload size={16} aria-hidden="true" />}
          {t(loading ? 'oauth.vertex.importing' : 'oauth.vertex.import')}
        </button>
      </div>
      </form>
    </Dialog>
  );
}
