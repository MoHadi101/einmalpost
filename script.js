/*
 * Einmalpost: vertrauliche Texte einmalig von Browser zu Browser übertragen.
 *
 * Link-Aufbau:  #<Art>.<Adresse>.<Schlüssel>
 *   Art        "s" = Empfänger holt etwas ab, "a" = Empfänger soll etwas eingeben
 *   Adresse    zufällige Kennung, über die sich die Browser finden
 *   Schlüssel  AES-256-Schlüssel. Der Teil hinter # wird nie an einen Server gesendet.
 */
const $ = id => document.getElementById(id);
const LIMIT = 10000;
const CONNECT_MS = 25000;

/* ---------- Anzeige ---------- */

const VIEWS = ['start', 'wait', 'open', 'reply', 'busy', 'result', 'end'];
function show(name) {
  for (const v of VIEWS) $('v-' + v).hidden = v !== name;
}
function busy(text) { $('busy-text').textContent = text; show('busy'); }
function end(title, text) {
  close();
  $('end-title').textContent = title;
  $('end-text').textContent = text;
  show('end');
}
// Inhalt sofort zeigen. Die Verbindung bleibt noch kurz offen, damit die Bestätigung ankommt.
function showResult(text) {
  clearTimeout(timer);
  const old = peer;
  peer = session = null;
  setTimeout(() => old?.destroy(), 1500);
  $('result').value = String(text).slice(0, LIMIT);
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
    $('wait-text').textContent = kind === 's' ? 'Schick ihn der Person, die den Inhalt bekommen soll.' : 'Schick ihn der Person, die dir etwas senden soll.';
    show('wait');
  });
  peer.on('disconnected', () => active() && !current.used && peer.reconnect());
  peer.on('error', err => active() && !current.used && !['webrtc', 'negotiation-failed'].includes(err.type) && connectionFailed(err));
  peer.on('connection', conn => {
    conn.on('data', async packet => {
      let msg;
      try { msg = await unseal(current, packet); } catch { return conn.close(); } // falscher Schlüssel
      if (!active()) return;

      if (kind === 's' && msg.type === 'open' && !current.used) {
        current.used = true;
        current.conn = conn;
        busy('Wird übertragen …');
        conn.send(await seal(current, { type: 'secret', nonce: msg.nonce, text: content.text }));
        content.text = '';
        timer = setTimeout(() => active() && end('Nicht bestätigt', 'Der Inhalt wurde gesendet, aber die Gegenseite hat den Empfang nicht bestätigt. Frag nach, ob er angekommen ist.'), CONNECT_MS);
      } else if (kind === 's' && msg.type === 'done' && conn === current.conn) {
        end('Zugestellt', 'Der Inhalt wurde einmal geöffnet. Der Link ist jetzt ungültig.');
      } else if (kind === 'a' && msg.type === 'open' && !current.used) {
        conn.send(await seal(current, { type: 'ask', nonce: msg.nonce, topic: content.topic, note: content.note }));
      } else if (kind === 'a' && msg.type === 'secret' && !current.used) {
        current.used = true;
        const done = await seal(current, { type: 'done', nonce: msg.nonce });
        conn.send(done);
        showResult(msg.text);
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
      if (kind === 's' && msg.type === 'secret') {
        const done = await seal(current, { type: 'done', nonce: current.nonce });
        showResult(msg.text);
        conn.send(done);
      } else if (kind === 'a' && msg.type === 'ask') {
        onAsk(msg);
      } else if (kind === 'a' && msg.type === 'done') {
        $('reply').value = '';
        end('Gesendet', 'Dein Text ist verschlüsselt angekommen. Der Link ist jetzt ungültig.');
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
$('generate').onclick = () => { $('secret').value = makePassword(); };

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
  timer = setTimeout(() => session === current && end('Nicht bestätigt', 'Die Gegenseite hat den Empfang nicht bestätigt. Frag nach, ob dein Text angekommen ist.'), CONNECT_MS);
  current.conn.send(await seal(current, { type: 'secret', nonce: current.nonce, text }));
};

async function copy(field, button) {
  const label = button.dataset.label ??= button.textContent;
  try { await navigator.clipboard.writeText(field.value); button.textContent = 'Kopiert'; }
  catch { field.focus(); field.select(); button.textContent = 'Bitte mit Strg+C kopieren'; }
  setTimeout(() => { button.textContent = label; }, 2000);
}
$('copy-url').onclick = e => copy($('url'), e.currentTarget);
$('copy-result').onclick = e => copy($('result'), e.currentTarget);

function reset() {
  close();
  for (const id of ['secret', 'topic', 'note', 'reply', 'result', 'url']) $(id).value = '';
  history.replaceState(null, '', location.pathname);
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
start();
