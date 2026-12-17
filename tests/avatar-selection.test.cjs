const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

// Drive the real editor, choosing when reads, image decoding and canvas encoding finish.
const script = fs.readFileSync(path.join(__dirname, '../app/static/avatar.js'), 'utf8');
function editor() {
  const reads = [], images = [], encodes = [], uploads = [];
  const controls = new Map();
  const root = { querySelector(selector) {
    if (!controls.has(selector)) controls.set(selector, Object.assign(new EventTarget(), {
      classList: { toggle() {}, remove() {} }, width: 512, height: 512,
      getContext: () => ({ clearRect() {}, drawImage() {} }),
    }));
    return controls.get(selector);
  } };
  const get = name => root.querySelector(`[data-avatar-${name}]`);
  get('file-name').textContent = 'No image selected';
  get('save').disabled = true;
  vm.runInNewContext(script, {
    document: { querySelector: () => root, createElement: () => ({
      getContext: () => ({ drawImage() {} }), toBlob: cb => encodes.push(cb),
    }) }, window: {},
    FileReader: class { readAsDataURL() { reads.push(this); } },
    Image: class { constructor() { images.push(this); this.naturalWidth = this.naturalHeight = 600; } },
    DataTransfer: class { files = []; items = { add: file => this.files.push(file) }; }, File,
    HTMLFormElement: class { submit() { uploads.push(get('input').files); } },
  });
  function choose(name, type = 'image/png') {
    get('input').files = name ? [{ name, type, size: 120 }] : [];
    get('input').dispatchEvent(new Event('change'));
  }
  function decode() {
    reads.at(-1).result = 'data:image/png;base64,dGVzdA==';
    reads.at(-1).onload();
    images.at(-1).onload();
  }
  const submit = () => get('form').dispatchEvent(new Event('submit', { cancelable: true }));
  return { get, choose, decode, submit, encodes, images, uploads };
}

test('replacing an image cannot submit the old crop while the new file is decoding', () => {
  const { get, choose, decode, submit, encodes } = editor();
  choose('first.png'); decode();
  choose('second.png');
  assert.equal(get('save').disabled, true);
  assert.equal(submit(), false); // no native submission of an unprocessed file
  assert.equal(encodes.length, 0);
  decode();
  assert.equal(get('save').disabled, false);
  assert.equal(get('file-name').textContent, 'second.png');
});

test('invalid, unreadable or cleared selection restores the current avatar and filename', () => {
  const { get, choose, decode, images } = editor();
  for (const reject of [() => choose('note.txt', 'text/plain'), () => {
    choose('broken.png'); images.at(-1).onerror();
  }, () => choose(null)]) {
    choose('valid.png'); decode(); reject();
    assert.equal(get('save').disabled, true);
    assert.equal(get('live-canvas').hidden, true);
    assert.equal(get('current-image').hidden, false);
    assert.equal(get('crop-stage').hidden, true);
    assert.equal(get('file-name').textContent, 'No image selected');
  }
});

test('a delayed encoder cannot submit after the user selects another image', () => {
  const { choose, decode, submit, encodes, uploads } = editor();
  const blob = new Blob(['avatar'], { type: 'image/webp' });
  choose('first.png'); decode(); submit();
  choose('second.png'); decode();
  encodes.shift()(blob);
  assert.equal(uploads.length, 0);
  submit(); encodes.shift()(blob);
  assert.equal(uploads.length, 1);
});
