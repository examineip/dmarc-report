'use strict';
// node tests/run.js
//
// The archives in tests/fixtures were written by Python's zipfile and gzip
// (tests/make-fixtures.py) - an independent producer, so the zip reader is
// tested against files it did not write. All reports are synthetic: RFC 5737
// documentation addresses and .example domains.

const path = require('path');
const fs = require('fs');
const assert = require('assert');
const d = require(path.join(__dirname, '..', 'dmarc-report.js'));

const FX = (n) => fs.readFileSync(path.join(__dirname, 'fixtures', n));

let passed = 0;
const failures = [];
const pending = [];

function check(label, fn) {
  const fail = (e) => failures.push(`${label}\n    ${String(e.message).split('\n').join('\n    ')}`);
  try {
    const r = fn();
    if (r && typeof r.then === 'function') { pending.push(r.then(() => { passed++; }, fail)); return; }
    passed++;
  } catch (e) { fail(e); }
}

const rejects = (p, re) => p.then(
  () => { throw new Error('expected a rejection'); },
  (e) => { assert.ok(re.test(e.message), e.message); });

// ---------------------------------------------------------------------------
// 1. Every container reads to the same report
// ---------------------------------------------------------------------------
const CONTAINERS = ['report.xml.gz', 'deflated.zip', 'stored.zip', 'streamed.zip', 'utf8-name.zip'];

check('baseline: the plain XML parses', () =>
  d.read(FX('report.xml')).then((r) => { assert.strictEqual(r.length, 1); }));

for (const f of CONTAINERS) {
  check(`${f} reads to exactly the same report as the plain XML`, () =>
    Promise.all([d.read(FX('report.xml')), d.read(FX(f))]).then(([a, b]) => {
      assert.strictEqual(b.length, 1);
      assert.deepStrictEqual(b[0], a[0]);
    }));
}

check('streamed.zip really does carry zero sizes in its local header', () => {
  // The case that breaks a reader which walks local headers instead of the
  // central directory: this archive is only readable the right way.
  const b = FX('streamed.zip');
  assert.ok(b.readUInt16LE(6) & 0x08, 'data-descriptor flag should be set');
  assert.strictEqual(b.readUInt32LE(18), 0, 'local compressed size should be 0');
  const [e] = d.zipEntries(new Uint8Array(b));
  assert.ok(e.compressedSize > 0, 'the central directory has the real size');
});

check('formats are recognised by magic bytes, not by file name', () =>
  // a gzip file handed over with no name at all, as a bare ArrayBuffer
  d.read(new Uint8Array(FX('report.xml.gz')).buffer).then((r) => {
    assert.strictEqual(r[0].org, 'Receiver & Co');
  }));

check('a zip holding two reports returns both, and skips the non-XML file', () =>
  d.read(FX('two-reports.zip')).then((r) => {
    assert.deepStrictEqual(r.map((x) => x.org), ['Receiver & Co', 'NS Receiver']);
  }));

check('a UTF-8 entry name is decoded as UTF-8 (general-purpose flag bit 11)', () => {
  const [e] = d.zipEntries(new Uint8Array(FX('utf8-name.zip')));
  assert.strictEqual(e.name, 'rapport-été.xml');
});

check('the browser path (DecompressionStream) reads the same archive, where supported', () => {
  let ok = false;
  try { new DecompressionStream('deflate-raw'); ok = true; } catch (e) { ok = false; }
  if (!ok) { return Promise.resolve(); }   // older Node: nothing to compare
  const dsInflate = (bytes, fmt) => {
    const s = new Blob([bytes]).stream().pipeThrough(new DecompressionStream(fmt));
    return new Response(s).arrayBuffer().then((b) => new Uint8Array(b));
  };
  return Promise.all([d.read(FX('deflated.zip')), d.read(FX('deflated.zip'), { inflate: dsInflate }),
                      d.read(FX('report.xml.gz'), { inflate: dsInflate })])
    .then(([a, b, c]) => { assert.deepStrictEqual(b, a); assert.deepStrictEqual(c, a); });
});

// ---------------------------------------------------------------------------
// 2. Bad archives fail loudly, with a reason
// ---------------------------------------------------------------------------
check('a zip with no XML in it says so', () =>
  rejects(d.read(FX('no-xml.zip')), /no \.xml/));

check('a truncated zip is rejected, not half-read', () =>
  rejects(d.read(FX('deflated.zip').subarray(0, 300)), /zip/));

check('ZIP64 is refused with a clear message', () => {
  const b = Buffer.from(FX('deflated.zip'));
  const eocd = b.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  b.writeUInt32LE(0xFFFFFFFF, eocd + 16);
  return rejects(d.read(b), /ZIP64/);
});

check('an encrypted entry is refused rather than decoded as garbage', () => {
  const b = Buffer.from(FX('stored.zip'));
  const cd = b.lastIndexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02]));
  b.writeUInt16LE(b.readUInt16LE(cd + 8) | 1, cd + 8);
  return rejects(d.read(b), /encrypted/);
});

check('an unknown compression method is named', () => {
  const b = Buffer.from(FX('stored.zip'));
  const cd = b.lastIndexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02]));
  b.writeUInt16LE(12, cd + 10);   // 12 = bzip2
  return rejects(d.read(b), /method 12/);
});

// ---------------------------------------------------------------------------
// 3. The XML reader
// ---------------------------------------------------------------------------
check('entities, numeric references, CDATA and comments', () => {
  const doc = d.parseXml('<?xml version="1.0"?><!-- c --><a><b>x &amp; y &#65;&#x42;</b><c><![CDATA[<raw> & ok]]></c></a>');
  const a = doc.children[0];
  assert.strictEqual(a.children[0].text, 'x & y AB');
  assert.strictEqual(a.children[1].text, '<raw> & ok');
});

check('namespace prefixes are read by local name', () => {
  const doc = d.parseXml('<x:feedback xmlns:x="urn:a"><x:record/></x:feedback>');
  assert.strictEqual(doc.children[0].name, 'feedback');
  assert.strictEqual(doc.children[0].children[0].name, 'record');
});

check('mismatched and unclosed tags throw', () => {
  assert.throws(() => d.parseXml('<a><b></a></b>'), /mismatched/);
  assert.throws(() => d.parseXml('<a><b>'), /unclosed/);
});

check('XML that is not an aggregate report is rejected', () =>
  rejects(d.read('<html><body>hello</body></html>'), /no <feedback>/));

// ---------------------------------------------------------------------------
// 4. The report and what it says
// ---------------------------------------------------------------------------
check('metadata, policy and dates are read', () =>
  d.read(FX('report.xml')).then(([r]) => {
    assert.strictEqual(r.org, 'Receiver & Co');
    assert.strictEqual(r.reportId, 'rep-<42>');
    assert.strictEqual(r.begin.toISOString(), '2025-09-24T00:00:00.000Z');
    assert.deepStrictEqual(r.policy, { domain: 'shop.example', p: 'quarantine', sp: 'reject',
                                       pct: '100', adkim: 'r', aspf: 'r' });
    assert.strictEqual(r.rows.length, 4);
  }));

check('a receiver override (forwarded) is kept on the row', () =>
  d.read(FX('report.xml')).then(([r]) => {
    const row = r.rows.find((x) => x.sourceIp === '192.0.2.11');
    assert.deepStrictEqual(row.overrides, [{ type: 'forwarded', comment: 'list' }]);
  }));

check('pass: DKIM or SPF passed AND aligned', () => {
  const row = { policyEvaluated: { dkim: 'pass', spf: 'fail' }, auth: { dkim: [], spf: [] } };
  assert.strictEqual(d.classify(row), 'pass');
});

check('misaligned: it authenticated, but as some other domain', () => {
  const row = {
    policyEvaluated: { dkim: 'fail', spf: 'fail' },
    auth: { dkim: [{ domain: 'tool.example', result: 'pass' }], spf: [] }
  };
  assert.strictEqual(d.classify(row), 'misaligned');
});

check('fail: nothing authenticated at all', () => {
  const row = { policyEvaluated: { dkim: 'fail', spf: 'fail' },
                auth: { dkim: [{ result: 'fail' }], spf: [{ result: 'softfail' }] } };
  assert.strictEqual(d.classify(row), 'fail');
});

check('the summary counts messages, not rows, and puts the worst sources first', () =>
  d.read(FX('report.xml')).then(([r]) => {
    const s = r.summary;
    assert.strictEqual(s.total, 170);
    assert.strictEqual(s.pass, 120);
    assert.strictEqual(s.misaligned, 40);
    assert.strictEqual(s.fail, 10);
    assert.strictEqual(s.passRate, 120 / 170);
    assert.deepStrictEqual(s.sources.map((x) => x.class), ['fail', 'fail', 'misaligned', 'pass']);
    assert.deepStrictEqual(s.byDisposition, { none: 123, quarantine: 47 });
  }));

check('a misaligned source names the domains it DID authenticate as', () =>
  d.read(FX('report.xml')).then(([r]) => {
    const m = r.summary.sources.find((x) => x.class === 'misaligned');
    assert.strictEqual(m.sourceIp, '198.51.100.25');
    assert.deepStrictEqual(m.authenticatedAs.sort(),
      ['bounce.newsletter-tool.example', 'newsletter-tool.example']);
  }));

check('an empty report has a null pass rate, not NaN', () => {
  const s = d.summarise({ rows: [] });
  assert.strictEqual(s.total, 0);
  assert.strictEqual(s.passRate, null);
});

check('non-bytes input is rejected', () => rejects(d.read(42), /bytes or a string/));

// ---------------------------------------------------------------------------
Promise.all(pending).then(() => {
  console.log(`${passed} passed, ${failures.length} failed`);
  if (failures.length) {
    console.log('');
    for (const f of failures) { console.log('  FAIL  ' + f); }
    process.exit(1);
  }
});
