type JsonRecord = Record<string, unknown>;

export type AuthImportUpload = { name: string; content: string };
export type AuthImportConversion = { uploads: AuthImportUpload[]; errors: string[] };

const isRecord = (value: unknown): value is JsonRecord =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const text = (value: unknown): string => typeof value === 'string' ? value.trim() : '';

const decodeJwtPayload = (token: string): JsonRecord => {
  const encoded = token.split('.')[1];
  if (!encoded) return {};
  try {
    const normalized = encoded.replace(/-/g, '+').replace(/_/g, '/');
    const binary = atob(normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '='));
    const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
    const parsed: unknown = JSON.parse(new TextDecoder().decode(bytes));
    return isRecord(parsed) ? parsed : {};
  } catch {
    return {};
  }
};

const credentialName = (kind: string, accountId: string, email: string, plan: string): string => {
  const base = [kind, accountId.slice(0, 8), email, plan]
    .filter(Boolean)
    .join('-')
    .replace(/[^A-Za-z0-9@._+-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^[.-]+|[.-]+$/g, '');
  return `${base || 'credential'}.json`;
};

const convertSub2Account = (account: JsonRecord, index: number): AuthImportUpload => {
  const tokens = isRecord(account.tokens) ? account.tokens : {};
  const accessToken = text(tokens.access_token);
  const refreshToken = text(tokens.refresh_token);
  if (!accessToken && !refreshToken) throw new Error(`account ${index + 1} has no access or refresh token`);

  const claims = decodeJwtPayload(text(tokens.id_token) || accessToken);
  const auth = isRecord(claims['https://api.openai.com/auth']) ? claims['https://api.openai.com/auth'] : {};
  const email = text(tokens.email) || text(account.email) || text(claims.email);
  const accountId = text(tokens.account_id) || text(tokens.chatgpt_account_id) || text(account.account_id) || text(auth.chatgpt_account_id);
  const provider = text(tokens.type) || text(account.type) || text(account.platform) || 'codex';
  const kind = provider === 'openai' ? 'codex' : provider;
  const plan = text(auth.chatgpt_plan_type) || text(account.plan_type) || text(tokens.plan_type);

  const credential: JsonRecord = {
    type: kind,
    access_token: accessToken,
    refresh_token: refreshToken,
    id_token: text(tokens.id_token),
    account_id: accountId,
    email,
    expired: text(tokens.expired),
    last_refresh: text(tokens.last_refresh) || text(account.last_refresh),
    plan_type: plan,
    chatgpt_plan_type: plan,
    subscription_active_until: text(auth.chatgpt_subscription_active_until),
    disabled: account.disabled === true || tokens.disabled === true,
  };
  for (const key of Object.keys(credential)) {
    if (credential[key] === '') delete credential[key];
  }

  return {
    name: credentialName(kind, accountId, email, plan),
    content: JSON.stringify(credential, null, 2),
  };
};

export function convertAuthImportFile(fileName: string, payload: unknown, rawContent: string): AuthImportConversion {
  if (Array.isArray(payload) || (isRecord(payload) && Array.isArray(payload.accounts))) {
    const accounts = Array.isArray(payload) ? payload : payload.accounts as unknown[];
    const uploads: AuthImportUpload[] = [];
    const errors: string[] = [];
    if (!accounts.length) errors.push(`${fileName}: empty list`);
    accounts.forEach((item, index) => {
      const converted = convertAuthImportFile(`${fileName.replace(/\.json$/i, '')}-${index + 1}.json`, item, JSON.stringify(item));
      uploads.push(...converted.uploads);
      errors.push(...converted.errors);
    });
    return { uploads, errors };
  }
  if (!isRecord(payload)) {
    return { uploads: [], errors: [`${fileName}: expected a JSON object`] };
  }

  if (isRecord(payload.tokens) || isRecord(payload.credentials)) {
    try {
      const tokens = payload.tokens ?? payload.credentials;
      const type = payload.type === 'oauth' ? payload.platform : payload.type;
      return { uploads: [convertSub2Account({ ...payload, tokens, type }, 0)], errors: [] };
    } catch {
      return { uploads: [], errors: [`${fileName}: missing tokens`] };
    }
  }
  const kind = text(payload.type) || text(payload.provider);
  if (!kind || !['access_token', 'refresh_token', 'api_key', 'token', 'session_token', 'cookie', 'api-key', 'private_key'].some(key => text(payload[key]))) {
    return { uploads: [], errors: [`${fileName}: invalid credential`] };
  }
  const name = fileName.startsWith('clipboard-') && (text(payload.account_id) || text(payload.email))
    ? credentialName(kind, text(payload.account_id), text(payload.email), text(payload.plan_type)) : fileName;
  return { uploads: [{ name, content: rawContent }], errors: [] };
}
