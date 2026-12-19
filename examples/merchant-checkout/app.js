'use strict';

const $ = (id) => document.getElementById(id);
const historyKey = 'mitch-merchant-preview-v1';
const historyLimit = 8;
const walletOrigin = 'https://askmi-wallet.pages.dev';
const publicOutcomes = Object.freeze({
  CONFIRMED: { title: 'Freigabe bestätigt', detail: 'Der fiktive 18+-Artikel kann freigegeben werden. Es wird keine Bestellung ausgelöst.', tone: 'good', symbol: '✓' },
  NOT_ELIGIBLE: { title: 'Altersgrenze nicht erfüllt', detail: 'Keine Freigabe. Der Aussteller hat für diesen Testfall 18+ = Nein bestätigt.', tone: 'negative', symbol: '×' },
  UNVERIFIABLE: { title: 'Nachweis nicht prüfbar', detail: 'Keine Freigabe. Das ist keine Aussage über das Alter.', tone: 'warning', symbol: '!' },
  CANCELLED: { title: 'In der Wallet abgebrochen', detail: 'Die Prüfung wurde abgebrochen. Der Artikel bleibt gesperrt.', tone: 'cancelled', symbol: '–' },
});
const clock = new Intl.DateTimeFormat('de-AT', { hour: '2-digit', minute: '2-digit' });
const dayLabel = new Intl.DateTimeFormat('de-AT', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });

let current = null;
let busy = false;
let expiryTimer;
let historyWritable = true;

function validOutcome(value) {
  return typeof value === 'string' && Object.hasOwn(publicOutcomes, value);
}

function safeHistory(raw) {
  if (!Array.isArray(raw)) return [];
  return raw.filter((row) =>
    row && typeof row.date === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(row.date) &&
    Number.isFinite(Date.parse(row.date)) && validOutcome(row.outcome)
  ).slice(0, historyLimit).map(({ date, outcome }) => ({ date, outcome }));
}

function readHistory() {
  try {
    return safeHistory(JSON.parse(localStorage.getItem(historyKey) ?? '[]'));
  } catch {
    return [];
  }
}

let history = readHistory();

function persistHistory() {
  try {
    if (history.length) localStorage.setItem(historyKey, JSON.stringify(safeHistory(history)));
    else localStorage.removeItem(historyKey);
    $('history-feedback').textContent = history.length ? '' : 'Testverlauf gelöscht.';
  } catch {
    historyWritable = false;
    $('history-feedback').textContent = 'Der Browser hat den Speicherzugriff blockiert. Der Verlauf wird nur hier im Tab angezeigt.';
  }
}

function renderHistory() {
  const elements = history.map(({ date, outcome }) => {
    const row = document.createElement('li');
    const label = document.createElement('strong');
    const time = document.createElement('time');
    label.textContent = publicOutcomes[outcome].title;
    time.dateTime = date;
    time.textContent = dayLabel.format(new Date(date));
    row.append(label, time);
    return row;
  });
  $('history-list').replaceChildren(...elements);
  $('empty').hidden = history.length > 0;
  $('clear').disabled = history.length === 0;
}

function renderState({ title, detail, tone = 'neutral', symbol = '–', receiptStatus = '' }) {
  $('state').dataset.tone = tone;
  $('state-symbol').textContent = symbol;
  $('status').textContent = title;
  $('detail').textContent = detail;
  $('receipt-status').textContent = receiptStatus;
  $('receipt-status').hidden = !receiptStatus;
}

function dropHandoff() {
  clearTimeout(expiryTimer);
  $('handoff').hidden = true;
  $('wallet-qr').removeAttribute('src');
  $('wallet-link').removeAttribute('href');
  $('expires').textContent = '';
}

function expire(session) {
  if (current !== session) return false;
  current = null;
  dropHandoff();
  $('receipt').disabled = true;
  $('start').textContent = 'Neuen Wallet-QR erstellen';
  renderState({
    title: 'Prüfung abgelaufen',
    detail: 'Die Sitzung ist beendet. Erstelle für einen neuen Versuch einen neuen QR-Code.',
    tone: 'warning',
    symbol: '!',
  });
  return true;
}

async function post(path, body) {
  const response = await fetch(path, {
    method: 'POST',
    cache: 'no-store',
    credentials: 'same-origin',
    headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(12000),
  });
  if (!response.ok) throw new Error('Relay request did not complete');
  return response.json();
}

function setBusy(next) {
  busy = next;
  $('start').disabled = next;
  $('receipt').disabled = next || !current;
  $('state').setAttribute('aria-busy', String(next));
}

$('start').addEventListener('click', async () => {
  if (busy) return;
  setBusy(true);
  if (!current) $('start').textContent = 'Wallet-QR erstellen';
  current = null;
  dropHandoff();
  renderState({ title: 'Prüfung wird vorbereitet', detail: 'Der Test-Shop startet eine neue Sitzung.' });
  try {
    const data = await post('/start');
    const wallet = new URL(data.walletUrl);
    const expiresAt = Date.parse(data.expiresAt);
    if (wallet.origin !== walletOrigin || wallet.pathname !== '/' ||
      typeof data.sessionId !== 'string' || !/^askmi_sess_[\w-]{36}$/.test(data.sessionId) ||
      !Number.isFinite(expiresAt) || expiresAt <= Date.now()) {
      throw new Error('Unexpected handoff format');
    }
    const qr = window.qrcode(0, 'M');
    qr.addData(wallet.href);
    qr.make();
    $('wallet-qr').src = qr.createDataURL(6, 24);
    $('wallet-link').href = wallet.href;
    $('expires').textContent = 'QR und Abruf gültig bis ' + clock.format(new Date(expiresAt)) + ' Uhr (Gerätezeit).';
    $('handoff').hidden = false;
    const session = { sessionId: data.sessionId, expiresAt };
    current = session;
    expiryTimer = setTimeout(() => expire(session), Math.min(2147483647, expiresAt - Date.now()));
    $('start').textContent = 'Neuen Wallet-QR erstellen';
    renderState({ title: 'Wartet auf die Wallet', detail: 'Bitte erst in der Wallet abschließen, dann hier das Ergebnis prüfen.' });
  } catch {
    dropHandoff();
    renderState({ title: 'Test konnte nicht starten', detail: 'Der lokale Testdienst antwortet nicht wie erwartet. Probiere es erneut.', tone: 'warning', symbol: '!' });
  } finally {
    setBusy(false);
  }
});

$('receipt').addEventListener('click', async () => {
  if (busy || !current) return;
  const session = current;
  if (Date.now() >= session.expiresAt) { expire(session); return; }
  setBusy(true);
  try {
    const data = await post('/check', { sessionId: session.sessionId });
    if (current !== session) return;
    if (data.merchant === 'expired' || Date.now() >= session.expiresAt) { expire(session); return; }
    if (data.merchant === 'pending') {
      renderState({ title: 'Wartet auf die Wallet', detail: 'Hier ist noch kein Ergebnis eingegangen.' });
      return;
    }
    const positive = data.outcome === 'CONFIRMED' && data.merchant === 'ready' && data.verified === true;
    const negative = validOutcome(data.outcome) && data.outcome !== 'CONFIRMED' && data.merchant === 'terminal';
    if (!positive && !negative) throw new Error('Unconfirmed relay result');
    const state = publicOutcomes[data.outcome];
    renderState({
      ...state,
      receiptStatus: positive
        ? 'Signatur bestätigt · Händler-Abruffrist: ' + clock.format(new Date(session.expiresAt)) + ' Uhr (Gerätezeit).'
        : 'Kein Händler-Beleg.',
    });
    current = null;
    dropHandoff();
    const localDay = new Date();
    const year = localDay.getFullYear();
    const month = String(localDay.getMonth() + 1).padStart(2, '0');
    const day = String(localDay.getDate()).padStart(2, '0');
    history = [{ date: [year, month, day].join('-'), outcome: data.outcome }, ...history].slice(0, historyLimit);
    persistHistory();
    renderHistory();
  } catch {
    if (current === session) renderState({
      title: 'Ergebnis momentan nicht verfügbar',
      detail: 'Es liegt keine bestätigte Freigabe vor. Du kannst innerhalb der Sitzung noch einmal prüfen.',
      tone: 'warning',
      symbol: '!',
    });
  } finally {
    setBusy(false);
  }
});

$('clear').addEventListener('click', () => {
  history = [];
  if (historyWritable) persistHistory();
  renderHistory();
});

renderHistory();
