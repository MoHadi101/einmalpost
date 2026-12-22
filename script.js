/*
 * Einmalpost: vertrauliche Texte einmalig von Browser zu Browser übertragen.
 *
 * Link-Aufbau:  #<Art>.<Adresse>.<Schlüssel>
 *   Art        "s" = Empfänger holt etwas ab, "a" = Empfänger soll etwas eingeben
 *   Adresse    zufällige Kennung, über die sich die Browser finden
 *   Schlüssel  AES-256-Schlüssel. Der Teil hinter # wird nie an einen Server gesendet.
 */
const $ = id => document.getElementById(id);
const LIMIT = 10_000_000; // Zeichen, schützt den Browser des Empfängers
const PART = 32_000;      // Lange Texte werden in Teilen übertragen
const PREVIEW = 300_000;  // mehr zeigt das Feld nicht an, sonst wird der Browser zäh
const WINDOW = 12;        // so viele Teile dürfen unbestätigt unterwegs sein
const CONNECT_MS = 25000;

/* ---------- Anzeige ---------- */

let received = ''; // ganzer empfangener Text, das Feld zeigt bei Riesentexten nur den Anfang
const VIEWS = ['start', 'wait', 'open', 'reply', 'busy', 'result', 'end'];
function show(name) {
  for (const v of VIEWS) $('v-' + v).hidden = v !== name;
  document.body.dataset.state = name;
  if (!['start', 'reply', 'result'].includes(name)) setWide(false);
}
function busy(text) {
  say($('busy-text'), text);
  $('progress').removeAttribute('value');
  show('busy');
}
function setWide(on) {
  document.body.classList.toggle('wide', on);
  document.querySelectorAll('[data-wide]').forEach(b => { say(b, on ? 'Kleiner' : b.closest('#v-result') ? 'Größer lesen' : 'Größer schreiben'); });
}
function end(title, text) {
  close();
  say($('end-title'), title);
  say($('end-text'), text);
  show('end');
}
// Schreibrichtung nach dem ersten Buchstaben. dir="auto" kann das auch, blockiert den
// Browser bei Millionen Zeichen aber viele Sekunden lang.
function aim(field) {
  const letter = field.value.slice(0, 2000).match(/\p{L}/u)?.[0];
  if (letter) field.dir = /[\p{Script=Arabic}\p{Script=Hebrew}]/u.test(letter) ? 'rtl' : 'ltr';
  else field.removeAttribute('dir');
}
// Inhalt sofort zeigen. Die Verbindung bleibt noch kurz offen, damit die Bestätigung ankommt.
function showResult(text) {
  clearTimeout(timer);
  const old = peer;
  peer = session = null;
  setTimeout(() => old?.destroy(), 1500);
  received = text;
  $('result').value = text.slice(0, PREVIEW);
  aim($('result'));
  $('cut').hidden = text.length <= PREVIEW;
  show('result');
}

/* ---------- Verschlüsselung ---------- */

const toText = bytes => btoa(Array.from(bytes, b => String.fromCharCode(b)).join('')).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const toBytes = text => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const random = n => crypto.getRandomValues(new Uint8Array(n));
const importKey = raw => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);

// "from" und die Adresse werden mitgeprüft, damit niemand Nachrichten zurückspiegeln kann.
const context = (from, address) => new TextEncoder().encode(`einmalpost|${from}|${address}`);

async function seal(session, message) {
  const iv = random(12);
  const data = new TextEncoder().encode(JSON.stringify(message));
  const box = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: context(session.me, session.address) }, session.key, data);
  return toText(iv) + '.' + toText(new Uint8Array(box));
}
async function unseal(session, packet) {
  const [iv, box] = String(packet).split('.').map(toBytes);
  const other = session.me === 'host' ? 'guest' : 'host';
  const data = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: context(other, session.address) }, session.key, box);
  return JSON.parse(new TextDecoder().decode(data));
}

function makePassword(length = 20) {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!#%+-=?@';
  const max = 256 - (256 % chars.length); // gleichmäßige Verteilung
  let out = '';
  while (out.length < length) for (const b of random(length)) if (b < max && out.length < length) out += chars[b % chars.length];
  return out;
}

/* ---------- Lange Texte in Teilen ---------- */

// Bricht ab, wenn längere Zeit nichts mehr ankommt.
function touch(current) {
  clearTimeout(timer);
  timer = setTimeout(() => session === current && end('Übertragung abgebrochen', 'Die Verbindung ist unterwegs abgerissen. Bitte erstellt einen neuen Link.'), CONNECT_MS);
}
async function sendText(current, conn, text, nonce) {
  const parts = Math.max(1, Math.ceil(text.length / PART));
  current.acked = 0;
  touch(current);
  for (let i = 0; i < parts; i++) {
    while (i - current.acked >= WINDOW) await new Promise(wake => { current.wake = wake; });
    if (session !== current) return;
    conn.send(await seal(current, { type: 'part', nonce, i, parts, data: text.slice(i * PART, (i + 1) * PART) }));
  }
  current.parts = parts;
}
function acknowledged(current, msg) {
  touch(current);
  current.acked++;
  if (msg.parts > 1) $('progress').value = current.acked / msg.parts;
  current.wake?.();
}
// Gibt den ganzen Text zurück, sobald alle Teile da sind.
async function receivePart(current, conn, msg) {
  const { i, parts, data } = msg;
  const box = current.inbox ??= { parts, list: [], count: 0 };
  const valid = Number.isInteger(parts) && parts > 0 && parts <= Math.ceil(LIMIT / PART) && parts === box.parts
    && Number.isInteger(i) && i >= 0 && i < parts && box.list[i] === undefined && typeof data === 'string' && data.length <= PART;
  if (!valid) return null;
  box.list[i] = data;
  box.count++;
  touch(current);
  if (parts > 1) $('progress').value = box.count / parts;
  const complete = box.count === parts;
  conn.send(await seal(current, { type: complete ? 'done' : 'got', nonce: msg.nonce, parts }));
  return complete ? box.list.join('') : null;
}

/* ---------- Verbindung ---------- */

let peer = null;
let session = null;
let timer = 0;

function close() {
  clearTimeout(timer);
  const old = peer;
  peer = session = null;
  if (old) old.destroy();
}

function connectionFailed(err) {
  if (err?.type === 'peer-unavailable') end('Dieser Link ist nicht mehr gültig', 'Er wurde schon benutzt, oder die andere Person hat ihre Seite geschlossen. Bitte lass dir einen neuen Link schicken.');
  else end('Keine Verbindung möglich', 'Prüfe deine Internetverbindung und versuche es noch einmal. Manche Firmennetze blockieren direkte Verbindungen.');
}

/* Gastgeber: erstellt den Link und wartet */
async function host(kind, content) {
  busy('Link wird erstellt …');
  const raw = random(32);
  const current = session = { me: 'host', address: 'ep-' + toText(random(16)).replace(/[-_]/g, 'x'), key: await importKey(raw), used: false };
  peer = new Peer(current.address);
  const active = () => session === current;
  timer = setTimeout(() => active() && connectionFailed(), CONNECT_MS);

  peer.on('open', () => {
    if (!active() || current.ready) return;
    current.ready = true;
    clearTimeout(timer);
    $('url').value = `${location.origin}${location.pathname}#${kind}.${current.address}.${toText(raw)}`;
    say($('wait-text'), kind === 's' ? 'Schick den Link der Person, die den Text lesen soll.' : 'Schick den Link der Person, die dir etwas senden soll.');
    show('wait');
  });
  peer.on('disconnected', () => active() && !current.used && peer.reconnect());
  peer.on('error', err => active() && !current.used && !['webrtc', 'negotiation-failed'].includes(err.type) && connectionFailed(err));
  peer.on('connection', conn => {
    conn.on('data', async packet => {
      let msg;
      try { msg = await unseal(current, packet); } catch { return conn.close(); } // falscher Schlüssel
      if (!active()) return;

      if (current.used && conn !== current.conn) return conn.close(); // schon vergeben

      if (kind === 's' && msg.type === 'open' && !current.used) {
        current.used = true;
        current.conn = conn;
        busy('Wird übertragen …');
        const text = content.text;
        content.text = '';
        sendText(current, conn, text, msg.nonce);
      } else if (kind === 's' && msg.type === 'got') {
        acknowledged(current, msg);
      } else if (kind === 's' && msg.type === 'done') {
        flare();
        end('Gelesen und verbrannt', 'Der Text ist angekommen. Der Link funktioniert jetzt nicht mehr.');
      } else if (kind === 'a' && msg.type === 'open') {
        conn.send(await seal(current, { type: 'ask', nonce: msg.nonce, topic: content.topic, note: content.note }));
      } else if (kind === 'a' && msg.type === 'part') {
        if (!current.used) {
          current.used = true;
          current.conn = conn;
          busy('Wird empfangen …');
        }
        const text = await receivePart(current, conn, msg);
        if (text !== null && active()) showResult(text);
      }
    });
  });
}

/* Gast: hat den Link geöffnet */
async function guest(kind, address, key, onAsk) {
  busy('Verbindung wird aufgebaut …');
  const current = session = { me: 'guest', address, key, nonce: toText(random(16)) };
  peer = new Peer();
  const active = () => session === current;
  timer = setTimeout(() => active() && connectionFailed(), CONNECT_MS);
  peer.on('error', err => active() && !current.answered && connectionFailed(err));
  peer.on('open', () => {
    if (!active() || current.conn) return;
    const conn = current.conn = peer.connect(address, { reliable: true });
    conn.on('open', async () => conn.send(await seal(current, { type: 'open', nonce: current.nonce })));
    conn.on('close', () => active() && end('Verbindung beendet', 'Die andere Person hat ihre Seite geschlossen, oder der Link wurde gerade schon benutzt.'));
    conn.on('data', async packet => {
      let msg;
      try { msg = await unseal(current, packet); } catch { return; }
      if (!active() || msg.nonce !== current.nonce) return;
      clearTimeout(timer);
      current.answered = true;
      if (kind === 's' && msg.type === 'part') {
        if (!current.inbox) busy('Wird empfangen …');
        const text = await receivePart(current, conn, msg);
        if (text !== null && active()) showResult(text);
      } else if (kind === 'a' && msg.type === 'got') {
        acknowledged(current, msg);
      } else if (kind === 'a' && msg.type === 'ask') {
        onAsk(msg);
      } else if (kind === 'a' && msg.type === 'done') {
        $('reply').value = '';
        flare();
        end('Sicher angekommen', 'Dein Text wurde verschlüsselt übertragen. Der Link funktioniert jetzt nicht mehr.');
      }
    });
  });
}

/* ---------- Bedienung ---------- */

function setTab(ask) {
  $('tab-send').setAttribute('aria-pressed', !ask);
  $('tab-ask').setAttribute('aria-pressed', ask);
  $('f-send').hidden = ask;
  $('f-ask').hidden = !ask;
}
$('tab-send').onclick = () => setTab(false);
$('tab-ask').onclick = () => setTab(true);
$('generate').onclick = () => {
  const field = $('secret');
  field.setRangeText(makePassword(), field.selectionStart, field.selectionEnd, 'end');
  field.focus();
  count();
};
document.querySelectorAll('[data-wide]').forEach(b => { b.onclick = () => setWide(!document.body.classList.contains('wide')); });

function count() {
  aim($('secret'));
  aim($('reply'));
  const n = $('secret').value.length;
  $('count').textContent = n ? t('{n} Zeichen', { n: n.toLocaleString(lang === 'ar' ? 'en' : lang) }) : '';
}
addEventListener('langchange', count);
for (const id of ['secret', 'reply']) $(id).oninput = () => {
  count();
  $(id).setCustomValidity($(id).value.length > LIMIT ? t('Der Text ist zu lang. Erlaubt sind 10 Millionen Zeichen.') : '');
};

$('f-send').onsubmit = e => {
  e.preventDefault();
  const text = $('secret').value;
  $('secret').value = '';
  host('s', { text });
};
$('f-ask').onsubmit = e => {
  e.preventDefault();
  host('a', { topic: $('topic').value.trim(), note: $('note').value.trim() });
};
$('f-reply').onsubmit = async e => {
  e.preventDefault();
  const current = session;
  if (!current) return;
  const text = $('reply').value;
  busy('Wird übertragen …');
  sendText(current, current.conn, text, current.nonce);
};

async function copy(field, button, text = field.value) {
  const label = button.id === 'copy-url' ? 'Link kopieren' : 'Kopieren';
  try { await navigator.clipboard.writeText(text); say(button, 'Kopiert'); }
  catch { field.focus(); field.select(); say(button, 'Bitte mit Strg+C kopieren'); }
  setTimeout(() => say(button, label), 2000);
}
$('copy-url').onclick = e => copy($('url'), e.currentTarget);
$('copy-result').onclick = e => copy($('result'), e.currentTarget, received);
$('save').onclick = () => {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([received], { type: 'text/plain;charset=utf-8' }));
  a.download = 'einmalpost.txt';
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
};
$('destroy').onclick = () => {
  document.body.classList.add('burning');
  flare();
  setTimeout(() => {
    document.body.classList.remove('burning');
    $('result').value = received = '';
    end('Verbrannt', 'Von dem Text ist hier nichts mehr übrig.');
  }, matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : 1500);
};

function reset() {
  close();
  received = '';
  for (const id of ['secret', 'topic', 'note', 'reply', 'result', 'url']) $(id).value = '';
  history.replaceState(null, '', location.pathname);
  count();
  setTab(false);
  show('start');
}
document.querySelectorAll('[data-reset]').forEach(b => { b.onclick = reset; });

window.addEventListener('beforeunload', e => { if (session?.me === 'host' && !session.used) e.preventDefault(); });
window.addEventListener('hashchange', () => { if (location.hash) start(); });

async function start() {
  close();
  if (!location.hash) return show('start');
  const [kind, address, secret] = location.hash.slice(1).split('.');
  history.replaceState(null, '', location.pathname); // Schlüssel nicht im Verlauf lassen
  let key;
  try {
    if (!/^[sa]$/.test(kind) || !/^ep-\w{20,24}$/.test(address)) throw 0;
    const raw = toBytes(secret);
    if (raw.length !== 32) throw 0;
    key = await importKey(raw);
  } catch { return end('Dieser Link ist unvollständig', 'Bitte kopiere ihn noch einmal vollständig, oder lass ihn dir neu schicken.'); }

  if (kind === 's') {
    show('open');
    $('open').onclick = () => guest(kind, address, key);
  } else {
    guest(kind, address, key, msg => {
      $('reply-topic').textContent = msg.topic;
      $('reply-note').textContent = msg.note;
      show('reply');
    });
  }
}

/* ---------- Tresortür zeichnen ---------- */

function flames(width, base, height, n, seed) {
  const step = width / n;
  let d = `M${-width / 2} ${base + 60}V${base}`;
  for (let i = 0; i < n; i++) {
    const x = -width / 2 + i * step;
    const h = height * (.6 + .4 * Math.abs(Math.sin(seed + i * 2.3))) * (1 - .4 * Math.abs(i - (n - 1) / 2) / (n / 2));
    d += `C${x - step * .1} ${base - h * .45} ${x + step * .65} ${base - h * .5} ${x + step * .42} ${base - h}C${x + step * 1.05} ${base - h * .6} ${x + step * .8} ${base - h * .15} ${x + step} ${base}`;
  }
  return d + `V${base + 60}Z`;
}
const layers = (w, y, h) => [[1, 1, 6, 'c92a12'], [.96, .74, 7, 'ff7a26'], [.92, .42, 8, 'ffd35c']]
  .map(([a, b, n, color], i) => `<path class="flame f${i}" fill="#${color}" d="${flames(w * a, y, h * b, n, i + 1)}"/>`).join('');
const around = (n, draw) => Array.from({ length: n }, (_, i) => `<g transform="rotate(${i * 360 / n})">${draw(i)}</g>`).join('');

$('door').innerHTML = `<defs>
  <linearGradient id="gold" x2="1" y2="1"><stop stop-color="#f6d288"/><stop offset="1" stop-color="#8d6426"/></linearGradient>
  <linearGradient id="steel" x2="1" y2="1"><stop stop-color="#535a69"/><stop offset="1" stop-color="#22252e"/></linearGradient>
  <radialGradient id="heat" cy=".9" r=".95"><stop stop-color="#e8641f"/><stop offset=".5" stop-color="#7c1f12"/><stop offset="1" stop-color="#1f0b0f"/></radialGradient>
  <clipPath id="window"><circle r="316"/></clipPath></defs>
  <circle r="438" fill="#0a0a0e"/><circle r="424" fill="url(#steel)"/>
  <g class="ring">${around(12, () => '<rect class="bolt" x="-20" y="-418" width="40" height="62" rx="10" fill="url(#gold)"/>')}</g>
  <circle r="336" fill="url(#gold)"/>
  <g clip-path="url(#window)"><circle r="316" fill="url(#heat)"/><g class="blaze">${layers(660, 320, 330)}</g>
  ${Array.from({ length: 26 }, (_, i) => `<circle class="spark s${i % 4}" cx="${Math.round(Math.sin(i * 7.1) * 270)}" cy="${Math.round(Math.cos(i * 3.7) * 150 - 60)}" r="${1.5 + i % 4}" fill="#ffb347"/>`).join('')}</g>`;
$('burn').innerHTML = `<g transform="translate(300 0)">${layers(640, 150, 150)}<rect x="-300" y="148" width="600" height="60" fill="#ffd35c"/></g>`;

function flare() {
  const door = $('door');
  door.classList.remove('flare');
  requestAnimationFrame(() => door.classList.add('flare'));
}

start();
