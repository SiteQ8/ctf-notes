// Draws the notes from commands.js, filters them and copies a command.
const TEAMS = { blue: 'Blue team', red: 'Red team', purple: 'Purple team' };
const list = document.getElementById('list');
const index = document.getElementById('index');
const field = document.getElementById('find');
const count = document.getElementById('count');
const flags = [...document.querySelectorAll('.flags input')];
const total = NOTES.reduce((n, s) => n + s.list.length, 0);

const escape = (s) => s.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

// escapes a text and marks the words that were searched for
function hit(text, q) {
  if (!q) return escape(text);
  const low = text.toLowerCase();
  let out = '';
  let from = 0;
  for (let at = low.indexOf(q); at >= 0; at = low.indexOf(q, from)) {
    out += `${escape(text.slice(from, at))}<mark>${escape(text.slice(at, at + q.length))}</mark>`;
    from = at + q.length;
  }
  return out + escape(text.slice(from));
}

function team(name, rows, q) {
  if (!rows.length) return '';
  const lines = rows.map(([, what, cmd]) => `<li><p>${hit(what, q)}</p><code>${hit(cmd, q)}</code><button type="button" class="copy" aria-label="Copy: ${escape(what)}">Copy</button></li>`);
  return `<div class="team" data-team="${name}"><h3>${TEAMS[name]}</h3><ul>${lines.join('')}</ul></div>`;
}

function draw() {
  const q = field.value.trim().toLowerCase();
  const shown = flags.filter((f) => f.checked).map((f) => f.value);
  const found = NOTES.map((s) => ({ ...s, list: s.list.filter(([t, what, cmd]) => shown.includes(t) && `${what} ${cmd}`.toLowerCase().includes(q)) }));
  const n = found.reduce((a, s) => a + s.list.length, 0);
  index.innerHTML = `<ul>${found.map((s) => `<li><a href="#${s.id}"${s.list.length ? '' : ' class="away"'}>${s.name} <span>${s.list.length}</span></a></li>`).join('')}</ul>`;
  list.innerHTML = found.filter((s) => s.list.length).map((s) => `<section class="subject" id="${s.id}"><h2>${s.name}</h2><p>${s.about}</p>${Object.keys(TEAMS).map((t) => team(t, s.list.filter((r) => r[0] === t), q)).join('')}</section>`).join('')
    || `<p class="none">${shown.length ? 'No command holds these words. Try one word, such as dig, sudo or 4624.' : 'No team is chosen. Choose a flag above to see its commands.'}</p>`;
  count.textContent = n === total ? `${total} commands` : `${n} of ${total} commands`;
}

async function copy(button) {
  const text = button.parentElement.querySelector('code').textContent;
  try { await navigator.clipboard.writeText(text); } catch (e) {
    const box = document.createElement('textarea');
    box.value = text;
    document.body.append(box);
    box.select();
    document.execCommand('copy');
    box.remove();
  }
  if (button.classList.contains('done')) return;
  const name = button.getAttribute('aria-label');
  button.textContent = 'Copied';
  button.setAttribute('aria-label', 'Copied');
  button.classList.add('done');
  setTimeout(() => { button.textContent = 'Copy'; button.setAttribute('aria-label', name); button.classList.remove('done'); }, 1500);
}

field.addEventListener('input', draw);
flags.forEach((f) => f.addEventListener('change', draw));
document.querySelector('.tools').addEventListener('submit', (e) => e.preventDefault());
list.addEventListener('click', (e) => { const b = e.target.closest('.copy'); if (b) copy(b); });
draw();
// the sections are drawn after the page loads, so a link to one of them is followed again
if (location.hash.length > 1) document.getElementById(location.hash.slice(1))?.scrollIntoView();
