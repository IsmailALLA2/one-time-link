import { drawField } from '/field.js';
import { proofOf, seal, unseal } from '/seal.js';

const MAX_TEXT = 10_000;
const MAX_FILES_BYTES = 25 * 1024 * 1024;
const $ = (id) => document.getElementById(id);
const still = matchMedia('(prefers-reduced-motion: reduce)');
const say = (message) => { $('status').textContent = message; };

const CAPTIONS = {
  create: 'Only noise. This is your message, really encrypted, updated as you type. Short or long, text always takes up the same space.',
  created: 'Locked noise, without the key. The key is only in what you send, never on the server.',
  sealed: 'Locked noise, without the key. Only what the sender gave you can open it.',
  opened: 'Nothing. Its copy was wiped before you saw this.',
  problem: 'Nothing readable, whatever happened to this link.',
};

const noise = () => crypto.getRandomValues(new Uint8Array(1024));

let shown = false;

// change: what else happens in the same moment, so the old screen fades out untouched.
function show(id, state, { bytes = noise(), change, focus = $(id).querySelector('h1') } = {}) {
  const swap = () => {
    change?.();
    for (const view of document.querySelectorAll('main > form, main > section')) view.hidden = view.id !== id;
    document.body.dataset.state = state;
    $('caption').textContent = CAPTIONS[id];
    drawField(bytes, id === 'opened' ? 'gone' : state);
    say('');
    focus.focus();
  };
  // The first screen appears at once; later ones cross-fade in browsers that can.
  if (shown && document.startViewTransition && !still.matches) document.startViewTransition(swap).ready.catch(() => {});
  else swap();
  shown = true;
}

function problem(title, text) {
  $('problem-title').textContent = title;
  $('problem-text').textContent = text;
  show('problem', 'gone');
}

// Runs a click's work with its button disabled, so a double click cannot fire twice.
async function busy(button, label, work) {
  const idle = button.textContent;
  button.disabled = true;
  button.textContent = label;
  say('');
  try { await work(); } catch { say('Could not reach the server. Check your connection and try again.'); }
  button.disabled = false;
  button.textContent = idle;
}

function limited(res) {
  const minutes = Math.ceil(res.headers.get('Retry-After') / 60);
  const hours = Math.ceil(minutes / 60);
  const wait = minutes === 1 ? '1 minute' : minutes <= 60 ? `${minutes} minutes` : `${hours} hours`;
  say(`Your network has reached its limit. Nothing was lost. Try again in ${wait}.`);
}

function size(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 ** 2) return `${Math.round(bytes / 1024)} KB`;
  return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
}

function fileRow(file, action) {
  const row = document.createElement('li');
  const name = document.createElement('bdi');
  const info = document.createElement('small');
  name.dir = 'ltr'; // keeps the real ending, such as .exe, last even in names with right-to-left letters
  name.textContent = file.name;
  info.textContent = size(file.size);
  row.append(name, info, action);
  return row;
}

// What would be lost if the page closed now, besides an unsent message.
const unsaved = new Set();
addEventListener('beforeunload', (event) => {
  if (unsaved.size || $('text').value || files.length) event.preventDefault();
});

// Sending

let files = [];

async function preview() {
  const { data } = await seal($('text').value);
  if (!$('create').hidden) drawField(data, 'open');
}
$('text').addEventListener('input', preview);
const total = (list) => list.reduce((sum, file) => sum + file.size, 0);

// Rows open and close smoothly, so the button below never jumps.
function slide(row, opening) {
  const open = { height: `${row.offsetHeight}px`, opacity: 1 };
  const shut = { height: 0, opacity: 0, paddingBlock: 0 };
  row.style.overflow = 'hidden';
  return row.animate(opening ? [shut, open] : [open, shut], { duration: still.matches ? 0 : 260, easing: 'cubic-bezier(.2, .8, .2, 1)' }).finished;
}

function drawRoom() {
  $('room').textContent = files.length
    ? `${size(total(files))} of 25 MB used`
    : 'or drop them anywhere, up to 25 MB';
}

function clearMessage() {
  $('text').value = '';
  files = [];
  $('files').replaceChildren();
  drawRoom();
}

function addRow(file) {
  const remove = document.createElement('button');
  remove.type = 'button';
  remove.className = 'button quiet';
  remove.textContent = 'Remove';
  remove.setAttribute('aria-label', `Remove ${file.name}`);
  const row = fileRow(file, remove);
  remove.addEventListener('click', () => {
    files = files.filter((other) => other !== file);
    drawRoom();
    $('pick').focus();
    slide(row, false).then(() => row.remove());
  });
  $('files').append(row);
  slide(row, true);
}

function addFiles(list) {
  const next = [...files, ...list];
  if (total(next) > MAX_FILES_BYTES) return say('Those files go over 25 MB in total, so they were not added.');
  say('');
  files = next;
  for (const file of list) addRow(file);
  drawRoom();
  preview();
}

$('pick').addEventListener('change', (event) => {
  addFiles(event.target.files);
  event.target.value = '';
});

// Handled on every screen: without this, a dropped file would replace the page and lose an opened secret.
const hasFiles = (event) => event.dataTransfer.types.includes('Files');
addEventListener('dragover', (event) => {
  if (!hasFiles(event)) return;
  event.preventDefault();
  document.body.classList.toggle('dropping', !$('create').hidden);
});
addEventListener('dragleave', (event) => {
  if (!event.relatedTarget) document.body.classList.remove('dropping');
});
addEventListener('drop', (event) => {
  if (!hasFiles(event)) return;
  event.preventDefault();
  document.body.classList.remove('dropping');
  if ($('create').hidden || $('make').disabled) return;
  if ([...event.dataTransfer.items].some((item) => item.webkitGetAsEntry?.()?.isDirectory)) {
    return say('Folders cannot be added. Zip the folder first, then add the zip file.');
  }
  addFiles(event.dataTransfer.files);
});

// Three times are buttons, the rest sit behind the ⋯. Choosing in one clears the other.
const timeButtons = document.querySelectorAll('[name=ttl]');
for (const radio of timeButtons) radio.addEventListener('change', () => { $('more').value = ''; });
$('more').addEventListener('change', () => { for (const radio of timeButtons) radio.checked = false; });

$('create').addEventListener('submit', async (event) => {
  event.preventDefault();
  if (!$('text').value && !files.length) {
    say('Write something or add a file first.');
    return $('text').focus();
  }
  const extra = $('text').value.length - MAX_TEXT;
  if (extra > 0) {
    say(`The text is ${extra.toLocaleString('en')} characters over the limit of 10,000. Shorten it or send it as a file.`);
    return $('text').focus();
  }
  const button = document.querySelector('[name=ttl]:checked');
  const ttl = button ?? $('more');
  const deadline = (button?.parentElement ?? $('more').selectedOptions[0]).textContent.trim().replace(/min$/, 'minutes');
  // Locked while sending: anything changed now would look sent but not be in the link.
  $('create').inert = true;
  await busy($('make'), 'Encrypting and sending', async () => {
    let sealed;
    try {
      sealed = await seal($('text').value, files);
    } catch {
      return say('One of the files could not be read. Remove it and add it again.');
    }
    const { data, key, proof } = sealed;
    const res = await fetch(`/api/secrets?ttl=${ttl.value}`, { method: 'POST', headers: { 'X-Proof': proof }, body: data });
    if (res.status === 429) return limited(res);
    if (!res.ok) return say('The server did not accept this. Nothing was saved. Try again later.');
    const id = await res.text();
    // The id goes last: it is plain hex, so chat apps never trim a trailing symbol off the link.
    $('link').value = `${location.origin}/#${key}.${id}`;
    $('summary').textContent = `It opens once. If nobody opens it, it is deleted after ${deadline}.`;
    show('created', 'locked', { bytes: data, change: clearMessage });
  });
  $('create').inert = false;
  if (!$('create').hidden) $('make').focus();
});

$('again').addEventListener('click', () => {
  unsaved.delete('link');
  show('create', 'open', {
    change: () => { $('link').value = ''; },
    focus: $('text'),
  });
});

// Receiving


for (const button of document.querySelectorAll('[data-copy]')) {
  button.addEventListener('click', async () => {
    const field = $(button.dataset.copy);
    try {
      await navigator.clipboard.writeText(field.value);
      unsaved.delete(button);
      unsaved.delete('link');
      say('Copied.');
    } catch {
      field.select();
      say('Copying was blocked. The text is selected, so press Ctrl+C or Cmd+C.');
    }
  });
}

const fragment = location.hash.slice(1);
// Checked before contacting the server, so a cut-off link never destroys the secret.
const link = fragment.match(/^([\w-]{43})\.([0-9a-f]{32})$/);

async function open() {
  const [, key, id] = link;
  const res = await fetch(`/api/secrets/${id}/open`, { method: 'POST', headers: { 'X-Proof': await proofOf(key) } });
  if (res.status === 429) return limited(res);
  if (res.status === 403) {
    return problem('This link is damaged', 'Some of its characters changed on the way. Nothing was opened or deleted, so copy the link again from the message.');
  }
  if (!res.ok && res.status !== 404) return say('The server had a problem. Wait a minute and try again.');
  history.replaceState(null, '', '/');
  if (res.status === 404) {
    return problem('This link no longer works', 'It was already opened, or it expired. If you never opened it, ' +
      'someone else may have: tell the sender to change any password in it and send a new link.');
  }

  let secret;
  try {
    secret = await unseal(new Uint8Array(await res.arrayBuffer()), key);
  } catch {
    return problem('It did not arrive intact', 'The download was cut off or changed, and the server has already deleted its copy. Ask the sender for a new link.');
  }

  $('note').hidden = !secret.text;
  $('secret').value = secret.text;
  if (secret.text) unsaved.add($('copy-secret'));
  $('received').hidden = !secret.files.length;
  $('downloads').replaceChildren(...secret.files.map((file) => {
    const save = document.createElement('a');
    save.className = 'button';
    save.textContent = 'Save';
    save.setAttribute('aria-label', `Save ${file.name}`);
    save.href = URL.createObjectURL(file);
    save.download = file.name;
    save.addEventListener('click', () => unsaved.delete(save));
    unsaved.add(save);
    return fileRow(file, save);
  }));
  show('opened', 'open');
}

$('sealed').addEventListener('submit', (event) => {
  event.preventDefault();
  busy($('open'), 'Unlocking', open);
});

// Pasting a link into a tab already on this site changes only the fragment, which does not reload.
addEventListener('hashchange', () => location.reload());

if (!globalThis.crypto?.subtle) {
  problem('This page needs HTTPS', 'Open it with an address that starts with https://');
} else if (link) {
  show('sealed', 'locked');
} else if (fragment) {
  problem('This link is incomplete', 'Copy the whole link from the message and open it again. Nothing has been opened or deleted.');
} else {
  show('create', 'open');
}
