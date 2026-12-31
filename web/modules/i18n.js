import en from '../locales/en.js';
import ru from '../locales/ru.js';

const catalogs = {
  en,
  ru
};
const storageKey = 'awg-language';

export function resolveLanguage(saved, browserLanguage) {
  if (Object.hasOwn(catalogs, saved)) return saved;
  const preferred = browserLanguage?.toLowerCase().split('-')[0];
  return Object.hasOwn(catalogs, preferred) ? preferred : 'en';
}

function preference() {
  const override = new URL(location.href).searchParams.get('lang');
  if (Object.hasOwn(catalogs, override)) return override;
  try {
    return localStorage.getItem(storageKey);
  } catch {
    // When storage is blocked, keep the preference in the current URL.
    return null;
  }
}

let language = 'en';

export function translate(locale, key, values = {}) {
  const catalog = catalogs[locale] ?? en;
  let message = catalog[key] ?? en[key];
  if (message && typeof message === 'object') {
    const form = new Intl.PluralRules(locale).select(values.count);
    message = message[form] ?? message.other;
  }
  if (typeof message !== 'string') return key;
  return message.replace(/\{(\w+)\}/g, (token, name) => values[name] ?? token);
}

export function t(key, values) {
  return translate(language, key, values);
}

export function roleName(role) {
  return ['superadmin', 'admin', 'user'].includes(role) ? t(role) : role;
}

export function dateTime(value) {
  return new Date(value).toLocaleString(language);
}

// Validation responses and older servers can supply just the public English message.
const messageCodes = new Map(Object.entries(en.errors).map(([code, text]) => [text, code]));

export function apiMessage(data, fallback = t('requestFailed'), locale = language) {
  const errors = catalogs[locale].errors;
  const code = data.code || messageCodes.get(data.error);
  return Object.hasOwn(errors, code) ? errors[code] : data.error || fallback;
}

function hasTemporaryData() {
  const sensitive = ['recovery-dialog', 'totp-setup-dialog', 'login-mfa-form', 'transfer-dialog'];
  if (sensitive.some(id => document.getElementById(id).getClientRects().length)) return true;
  return Array.from(document.querySelectorAll('form[data-edited]')).some(form => form.getClientRects().length);
}

export function initLanguage() {
  language = resolveLanguage(preference(), navigator.language);
  document.documentElement.lang = language;
  for (const element of document.querySelectorAll('[data-i18n]')) {
    element.textContent = t(element.dataset.i18n);
  }
  for (const attribute of ['aria-label', 'placeholder', 'alt']) {
    const marker = 'data-i18n-' + attribute;
    for (const element of document.querySelectorAll('[' + marker + ']')) {
      element.setAttribute(attribute, t(element.getAttribute(marker)));
    }
  }

  const selector = document.getElementById('language');
  selector.value = language;
  selector.addEventListener('change', () => {
    const next = selector.value;
    selector.value = language;
    if (next === language) return;
    if (hasTemporaryData() && !window.confirm(t('switchWarning'))) return;
    const url = new URL(location.href);
    try {
      localStorage.setItem(storageKey, next);
    } catch {
      url.searchParams.set('lang', next);
      location.replace(url);
      return;
    }
    if (url.searchParams.has('lang')) {
      url.searchParams.delete('lang');
      location.replace(url);
    } else location.reload();
  });
  document.addEventListener('input', event => {
    if (event.target.form) event.target.form.dataset.edited = 'true';
  });
  document.addEventListener('reset', event => delete event.target.dataset.edited);
}

// Import previews expose complete English lines. Match only known templates,
// preserving the original values and any new warnings we don't recognize.
const planPatterns = Object.entries(en.plan).map(([key, text]) => {
  const pattern = text.split(/(\{\w+\})/).map((part, index) =>
    index % 2 ? '(?<' + part.slice(1, -1) + '>.*)' : part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  ).join('');
  return [key, new RegExp('^' + pattern + '$')];
});

export function importLine(line, locale = language) {
  if (locale === 'en') return line;
  const catalog = catalogs[locale];
  for (const [key, pattern] of planPatterns) {
    const match = pattern.exec(line);
    if (!match) continue;
    const values = match.groups || {};
    if (values.limit === 'unlimited') values.limit = catalog.unlimited;
    if (key === 'policy') {
      for (const field of ['before', 'after']) {
        if (values[field] === 'true') values[field] = catalog.enabled;
        if (values[field] === 'false') values[field] = catalog.disabled;
      }
    }
    return catalog.plan[key].replace(/\{(\w+)\}/g, (_, name) => values[name]);
  }
  return line;
}
