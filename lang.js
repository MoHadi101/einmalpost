/*
 * Sprachumschaltung. Der deutsche Text steht im HTML, TEXTS (texts.js) enthält
 * zu jedem deutschen Text [Englisch, Arabisch].
 * Reihenfolge: ?lang=… in der Adresse, eigene Wahl, Browsersprache, Englisch.
 */
const LANGS = { en: 'English', de: 'Deutsch', ar: 'العربية' };
let lang = (() => {
  const wanted = [new URLSearchParams(location.search).get('lang')];
  try { wanted.push(localStorage.getItem('lang')); } catch {}
  wanted.push(...(navigator.languages || [navigator.language]));
  return wanted.map(l => String(l).slice(0, 2).toLowerCase()).find(l => l in LANGS) || 'en';
})();

const spoken = new Map(); // Textknoten, Element oder Attribut -> deutscher Text

function t(key, vars = {}) {
  const row = Object.hasOwn(TEXTS, key) ? TEXTS[key] : null;
  const text = lang === 'de' || !row ? key : row[lang === 'en' ? 0 : 1];
  return text.replace(/\{(\w+)\}/g, (_, name) => vars[name]);
}
// Setzt einen Text, der beim Umschalten mit übersetzt wird.
function say(el, key, vars) {
  for (const node of el.childNodes) spoken.delete(node);
  spoken.set(el, { key, set: text => { el.textContent = text; }, vars });
  el.textContent = t(key, vars);
}
function setLang(next, save) {
  lang = next;
  if (save) try { localStorage.setItem('lang', lang); } catch {}
  const root = document.documentElement;
  root.lang = lang;
  root.dir = lang === 'ar' ? 'rtl' : 'ltr';
  for (const { key, set, vars } of spoken.values()) set(t(key, vars));
  document.querySelectorAll('.lang').forEach(box => {
    box.firstChild.textContent = lang.toUpperCase();
    box.lastChild.value = lang;
  });
  dispatchEvent(new Event('langchange'));
}

document.documentElement.classList.add('translating'); // kein kurzes Aufblitzen der falschen Sprache
document.addEventListener('DOMContentLoaded', () => {
  const walker = document.createTreeWalker(document.documentElement, NodeFilter.SHOW_TEXT);
  while (walker.nextNode()) {
    const node = walker.currentNode;
    if (node.parentElement.closest('script, style, textarea') || spoken.has(node.parentElement)) continue;
    const [, before, key, after] = node.nodeValue.match(/^(\s*)([^]*?)(\s*)$/);
    if (key) spoken.set(node, { key, set: text => { node.nodeValue = before + text + after; } });
  }
  for (const name of ['placeholder', 'aria-label', 'alt'])
    for (const el of document.querySelectorAll(`[${name}]`))
      if (el.getAttribute(name)) spoken.set({}, { key: el.getAttribute(name), set: text => el.setAttribute(name, text) });

  for (const slot of document.querySelectorAll('.lang')) {
    const code = document.createElement('span');
    code.ariaHidden = 'true';
    const select = document.createElement('select');
    select.setAttribute('aria-label', 'Language / Sprache / اللغة');
    for (const [value, name] of Object.entries(LANGS)) select.add(new Option(name, value));
    select.onchange = () => setLang(select.value, true);
    slot.replaceChildren(code, select);
  }
  setLang(lang);
  document.documentElement.classList.remove('translating');
});
