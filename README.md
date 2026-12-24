# dmarc-report

Read DMARC aggregate reports, and find the senders that authenticate — **but not as you**.

Mailbox providers send these reports daily once your DMARC record has a `rua=` address. They
arrive as `.zip`, `.gz` or bare `.xml`, and they are unreadable as they come. This reads all
three, in Node or in the browser, with no dependencies.

```js
const dmarcReport = require('./dmarc-report');

const [report] = await dmarcReport.read(fs.readFileSync('google.com!example.com!1758672000.zip'));

report.summary;
// {
//   total: 170, pass: 120, misaligned: 40, fail: 10, passRate: 0.705...,
//   sources: [
//     { sourceIp: '203.0.113.66',  class: 'fail',       count: 7,   authenticatedAs: [] },
//     { sourceIp: '198.51.100.25', class: 'misaligned', count: 40,
//       authenticatedAs: ['newsletter-tool.example', 'bounce.newsletter-tool.example'] },
//     { sourceIp: '192.0.2.10',    class: 'pass',       count: 120, authenticatedAs: [] },
//     ...
//   ]
// }
```

## The one thing worth reading these reports for

Every row carries two sets of results, and the difference between them is the finding:

- **`policyEvaluated`** — the DMARC result: did DKIM or SPF pass **and align** with the domain in
  the `From:` header?
- **`auth`** — the raw results, for whichever domain each check happened to run against.

When the raw check passed but the aligned one failed, the mail authenticated perfectly well —
**as someone else's domain**. That is almost always a legitimate service sending as you without
being set up to sign as you: a newsletter tool, a CRM, a helpdesk. It fails DMARC today, and it
will be quarantined or rejected the day you tighten your policy.

Those rows are classed `misaligned`, and `authenticatedAs` lists the domains they did pass for —
which is what tells you *which* service it is. Setting up that service's custom domain or DKIM
key fixes it.

| class | meaning |
|---|---|
| `pass` | DKIM or SPF passed **and** aligned. |
| `misaligned` | Authenticated, but as another domain. Usually one of your own services — fixable. |
| `fail` | Nothing authenticated. Forged, or badly broken. |

Sources are sorted worst first. Counts are **messages**, not rows. A receiver's local override
(for example `forwarded` for a mailing list) is kept on each row in `overrides`, and
`disposition` records what the receiver actually did.

## Reading the archive

**Zip entries are located through the central directory.** The tempting shortcut is to walk the
local headers from the front. Archives written to a stream carry *zero* sizes in their local
headers and put the real ones in a data descriptor after the data, so the shortcut reads nothing.
The central directory always has the real sizes. The test fixtures include such an archive.

**Formats are recognised by their magic bytes**, not their file names, which are unreliable.

**Decompression uses what the environment has.** Node's `zlib` when present, because
`DecompressionStream('deflate-raw')` only arrived in recent Node releases; `DecompressionStream`
in browsers. Pass `opts.inflate` to supply your own.

**XML is read by a small built-in reader**, because Node has no `DOMParser`. It handles the
declaration, comments, CDATA, entities and namespace prefixes — DMARCbis reports use a namespace —
and reads elements by local name, so `<x:record>` and `<record>` are the same.

Not supported, and refused with a clear message rather than decoded as garbage: ZIP64, encrypted
entries, and compression methods other than stored and deflate. A DMARC report never needs any
of them.

## API

| call | returns |
|---|---|
| `read(input, opts)` | Promise of an array of parsed, summarised reports — a zip can hold several. `input` is a `Uint8Array`, `ArrayBuffer`, `Buffer` or XML string. |
| `extract(input, opts)` | Promise of the XML text(s), decompressed. |
| `parseReport(xml)` | One report as plain objects. |
| `summarise(report)` | Totals, pass rate, and sources worst first. |
| `classify(row)` | `'pass'`, `'misaligned'` or `'fail'`. |

## Tests

```
node tests/run.js                 # 29 checks
python tests/make-fixtures.py     # rebuild the test archives
```

The archives are written by **Python's `zipfile` and `gzip`** — an independent producer, so the
reader is tested against files it did not write: deflated, stored, streamed with data
descriptors, several reports in one zip, a UTF-8 entry name, and a namespaced report. Each must
read to exactly the same result as the plain XML.

CI rebuilds those archives with Python 3.10, 3.12 and 3.13 and reads the fresh ones. It does not
byte-compare against the committed files: `zipfile` stamps the current time into every entry, so
that comparison would mean nothing.

**All reports in the tests are synthetic** — RFC 5737 documentation addresses and `.example`
domains. No real report is included.

The suite was also checked against three deliberately broken versions of the library — sizes
read from the local header, raw results ignored, entities left undecoded — and fails on each.

## Live version

Drop a report file in, nothing is uploaded: **https://tools.examineip.com/dmarc-report-reader/**

## Licence

MIT
