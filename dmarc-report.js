/*!
 * dmarc-report — read DMARC aggregate reports (zip, gzip or plain XML) and say who
 * is sending mail as your domain, and which senders pass authentication but not
 * as YOU - the unconfigured third-party senders these reports exist to find.
 * Works in Node 18+ (require) and the browser (window.dmarcReport). No dependencies.
 * MIT licence — https://github.com/examineip/dmarc-report
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.dmarcReport = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  /* ------------------------------------------------------------ inflation */

  /**
   * Decompress with whatever the environment has. Node's zlib is used when it
   * is there, because DecompressionStream('deflate-raw') only arrived in recent
   * Node releases; browsers use DecompressionStream, which every current one
   * supports for both formats. format is 'gzip' or 'deflate-raw'.
   */
  function defaultInflate(bytes, format) {
    var zlib = null;
    try {
      if (typeof process !== 'undefined' && process.versions && process.versions.node) {
        zlib = require('zlib');
      }
    } catch (e) { zlib = null; }

    if (zlib) {
      return new Promise(function (resolve, reject) {
        var fn = format === 'gzip' ? zlib.gunzip : zlib.inflateRaw;
        fn(Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength), function (err, out) {
          if (err) { reject(new Error('could not decompress: ' + err.message)); return; }
          resolve(new Uint8Array(out.buffer, out.byteOffset, out.byteLength));
        });
      });
    }
    if (typeof DecompressionStream !== 'function') {
      return Promise.reject(new Error('no decompressor available - pass opts.inflate'));
    }
    var stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream(format));
    return new Response(stream).arrayBuffer().then(function (buf) { return new Uint8Array(buf); });
  }

  function toBytes(input) {
    if (input instanceof Uint8Array) { return input; }
    if (input instanceof ArrayBuffer) { return new Uint8Array(input); }
    if (ArrayBuffer.isView(input)) { return new Uint8Array(input.buffer, input.byteOffset, input.byteLength); }
    return null;
  }

  function utf8(bytes) {
    return new TextDecoder('utf-8').decode(bytes);
  }

  /* ------------------------------------------------------------------ zip */

  var SIG_EOCD = 0x06054b50;
  var SIG_CENTRAL = 0x02014b50;
  var SIG_LOCAL = 0x04034b50;

  /**
   * List a zip's entries from its CENTRAL DIRECTORY.
   *
   * Scanning for local headers from the front is the tempting shortcut, and it
   * fails on archives written to a stream: those set the sizes in the local
   * header to zero and put the real ones in a data descriptor after the data.
   * The central directory always carries the real sizes.
   */
  function zipEntries(bytes) {
    var dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (bytes.length < 22) { throw new Error('not a zip: too short'); }

    /* the end-of-central-directory record sits in the last 22 bytes plus up
       to 65535 bytes of archive comment */
    var eocd = -1;
    var floor = Math.max(0, bytes.length - 22 - 65535);
    for (var i = bytes.length - 22; i >= floor; i--) {
      if (dv.getUint32(i, true) === SIG_EOCD) { eocd = i; break; }
    }
    if (eocd < 0) { throw new Error('not a zip: no end-of-central-directory record'); }

    var count = dv.getUint16(eocd + 10, true);
    var cdOffset = dv.getUint32(eocd + 16, true);
    if (count === 0xFFFF || cdOffset === 0xFFFFFFFF) {
      throw new Error('ZIP64 archives are not supported');
    }
    if (cdOffset >= bytes.length) { throw new Error('corrupt zip: central directory out of range'); }

    var entries = [];
    var p = cdOffset;
    for (var n = 0; n < count; n++) {
      if (p + 46 > bytes.length || dv.getUint32(p, true) !== SIG_CENTRAL) {
        throw new Error('corrupt zip: bad central directory entry');
      }
      var flags = dv.getUint16(p + 8, true);
      var nameLen = dv.getUint16(p + 28, true);
      var extraLen = dv.getUint16(p + 30, true);
      var commentLen = dv.getUint16(p + 32, true);
      var nameBytes = bytes.subarray(p + 46, p + 46 + nameLen);
      entries.push({
        name: (flags & 0x800) ? utf8(nameBytes) : latin1(nameBytes),  /* bit 11: UTF-8 name */
        method: dv.getUint16(p + 10, true),
        compressedSize: dv.getUint32(p + 20, true),
        size: dv.getUint32(p + 24, true),
        localOffset: dv.getUint32(p + 42, true),
        encrypted: (flags & 1) === 1
      });
      p += 46 + nameLen + extraLen + commentLen;
    }
    return entries;
  }

  function latin1(b) {
    var s = '';
    for (var i = 0; i < b.length; i++) { s += String.fromCharCode(b[i]); }
    return s;
  }

  /** Read one entry's bytes, decompressed. */
  function zipRead(bytes, entry, inflate) {
    var dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (entry.encrypted) { return Promise.reject(new Error('encrypted zip entries are not supported')); }
    var at = entry.localOffset;
    if (at + 30 > bytes.length || dv.getUint32(at, true) !== SIG_LOCAL) {
      return Promise.reject(new Error('corrupt zip: bad local header'));
    }
    /* the local header's own name/extra lengths can differ from the central
       directory's, so they are read here, not reused */
    var start = at + 30 + dv.getUint16(at + 26, true) + dv.getUint16(at + 28, true);
    var end = start + entry.compressedSize;
    if (end > bytes.length) { return Promise.reject(new Error('corrupt zip: entry runs past the end')); }
    var data = bytes.subarray(start, end);
    if (entry.method === 0) { return Promise.resolve(data); }
    if (entry.method === 8) { return inflate(data, 'deflate-raw'); }
    return Promise.reject(new Error('unsupported zip compression method ' + entry.method));
  }

  /**
   * Turn whatever a mailbox provider sent - .zip, .gz, or bare XML - into XML
   * text. Formats are recognised by their magic bytes, not their file names,
   * because the names are unreliable.
   */
  function extract(input, opts) {
    opts = opts || {};
    var inflate = opts.inflate || defaultInflate;
    if (typeof input === 'string') { return Promise.resolve([input]); }
    var bytes = toBytes(input);
    if (!bytes) { return Promise.reject(new Error('expected bytes or a string')); }

    if (bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b) {
      return inflate(bytes, 'gzip').then(function (b) { return [utf8(b)]; });
    }
    if (bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b) {
      var entries;
      try { entries = zipEntries(bytes); } catch (e) { return Promise.reject(e); }
      var xml = entries.filter(function (e) { return /\.xml$/i.test(e.name); });
      if (!xml.length) { return Promise.reject(new Error('the zip contains no .xml file')); }
      return Promise.all(xml.map(function (e) { return zipRead(bytes, e, inflate).then(utf8); }));
    }
    return Promise.resolve([utf8(bytes)]);
  }

  /* ------------------------------------------------------------------ XML */

  var ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };

  function decodeEntities(s) {
    return s.replace(/&(#x[0-9a-f]+|#[0-9]+|[a-z]+);/gi, function (m, e) {
      if (e.charAt(0) === '#') {
        var n = e.charAt(1).toLowerCase() === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
        return isNaN(n) || n > 0x10FFFF ? m : String.fromCodePoint(n);
      }
      return Object.prototype.hasOwnProperty.call(ENTITIES, e) ? ENTITIES[e] : m;
    });
  }

  /**
   * A deliberately small XML reader: enough for the aggregate report schema,
   * and the same in Node and the browser (Node has no DOMParser). Handles the
   * declaration, comments, CDATA, processing instructions, entities and
   * namespace prefixes - which DMARCbis reports use. Element names are stored
   * by LOCAL name, so <rua:record> and <record> read the same. Attributes are
   * skipped: the report schema carries nothing in them.
   *
   * Returns the root element, or throws on malformed nesting.
   */
  function parseXml(src) {
    var root = { name: '#root', children: [], text: '' };
    var stack = [root];
    var i = 0;
    var n = src.length;

    while (i < n) {
      var lt = src.indexOf('<', i);
      if (lt < 0) { stack[stack.length - 1].text += decodeEntities(src.slice(i)); break; }
      if (lt > i) { stack[stack.length - 1].text += decodeEntities(src.slice(i, lt)); }

      if (src.startsWith('<!--', lt)) {
        var ce = src.indexOf('-->', lt + 4);
        if (ce < 0) { throw new Error('unterminated comment'); }
        i = ce + 3; continue;
      }
      if (src.startsWith('<![CDATA[', lt)) {
        var de = src.indexOf(']]>', lt + 9);
        if (de < 0) { throw new Error('unterminated CDATA'); }
        stack[stack.length - 1].text += src.slice(lt + 9, de);
        i = de + 3; continue;
      }
      if (src.startsWith('<?', lt)) {
        var pe = src.indexOf('?>', lt + 2);
        if (pe < 0) { throw new Error('unterminated processing instruction'); }
        i = pe + 2; continue;
      }
      if (src.startsWith('<!', lt)) {                   /* DOCTYPE */
        var ge = src.indexOf('>', lt + 2);
        if (ge < 0) { throw new Error('unterminated declaration'); }
        i = ge + 1; continue;
      }

      var gt = src.indexOf('>', lt + 1);
      if (gt < 0) { throw new Error('unterminated tag'); }
      var tag = src.slice(lt + 1, gt);

      if (tag.charAt(0) === '/') {
        var closeName = localName(tag.slice(1).trim());
        var top = stack.pop();
        if (!top || top === root || top.name !== closeName) {
          throw new Error('mismatched </' + closeName + '>');
        }
      } else {
        var selfClosing = tag.charAt(tag.length - 1) === '/';
        var name = localName(tag.replace(/\/$/, '').trim().split(/\s+/)[0]);
        if (!name) { throw new Error('empty tag'); }
        var el = { name: name, children: [], text: '' };
        stack[stack.length - 1].children.push(el);
        if (!selfClosing) { stack.push(el); }
      }
      i = gt + 1;
    }
    if (stack.length !== 1) { throw new Error('unclosed <' + stack[stack.length - 1].name + '>'); }
    return root;
  }

  function localName(q) {
    var c = q.indexOf(':');
    return (c >= 0 ? q.slice(c + 1) : q).toLowerCase();
  }

  function child(el, name) {
    if (!el) { return null; }
    for (var i = 0; i < el.children.length; i++) {
      if (el.children[i].name === name) { return el.children[i]; }
    }
    return null;
  }

  function childrenNamed(el, name) {
    return el ? el.children.filter(function (c) { return c.name === name; }) : [];
  }

  function text(el, name) {
    var c = name ? child(el, name) : el;
    return c ? c.text.trim() : '';
  }

  /* ---------------------------------------------------------- the report */

  /**
   * Parse one aggregate report (RFC 7489 Appendix C) into plain objects.
   *
   * Each row carries TWO sets of results, and the difference between them is
   * the most useful thing in the report:
   *   policyEvaluated.dkim / .spf  - the DMARC result: passed AND aligned with
   *                                  the From: domain
   *   auth.dkim[] / auth.spf[]     - the raw result, for whichever domain the
   *                                  check happened to be run against
   */
  function parseReport(xml) {
    var doc = parseXml(xml);
    var fb = child(doc, 'feedback');
    if (!fb) { throw new Error('not a DMARC aggregate report: no <feedback> element'); }

    var meta = child(fb, 'report_metadata');
    var range = child(meta, 'date_range');
    var pol = child(fb, 'policy_published');

    var rows = childrenNamed(fb, 'record').map(function (rec) {
      var row = child(rec, 'row');
      var pe = child(row, 'policy_evaluated');
      var ids = child(rec, 'identifiers');
      var ar = child(rec, 'auth_results');
      var count = parseInt(text(row, 'count'), 10);

      var dkimAuth = childrenNamed(ar, 'dkim').map(function (d) {
        return { domain: text(d, 'domain').toLowerCase(), selector: text(d, 'selector'),
                 result: text(d, 'result').toLowerCase() };
      });
      var spfAuth = childrenNamed(ar, 'spf').map(function (s) {
        return { domain: text(s, 'domain').toLowerCase(), scope: text(s, 'scope'),
                 result: text(s, 'result').toLowerCase() };
      });

      return {
        sourceIp: text(row, 'source_ip'),
        count: isNaN(count) ? 0 : count,
        disposition: (text(pe, 'disposition') || 'none').toLowerCase(),
        policyEvaluated: {
          dkim: (text(pe, 'dkim') || 'none').toLowerCase(),
          spf: (text(pe, 'spf') || 'none').toLowerCase()
        },
        overrides: childrenNamed(pe, 'reason').map(function (r) {
          return { type: text(r, 'type'), comment: text(r, 'comment') };
        }),
        headerFrom: text(ids, 'header_from').toLowerCase(),
        envelopeFrom: text(ids, 'envelope_from').toLowerCase(),
        auth: { dkim: dkimAuth, spf: spfAuth }
      };
    });

    var begin = parseInt(text(range, 'begin'), 10);
    var end = parseInt(text(range, 'end'), 10);
    return {
      org: text(meta, 'org_name'),
      email: text(meta, 'email'),
      reportId: text(meta, 'report_id'),
      begin: isNaN(begin) ? null : new Date(begin * 1000),
      end: isNaN(end) ? null : new Date(end * 1000),
      policy: {
        domain: text(pol, 'domain').toLowerCase(),
        p: text(pol, 'p').toLowerCase(),
        sp: text(pol, 'sp').toLowerCase(),
        pct: text(pol, 'pct'),
        adkim: text(pol, 'adkim').toLowerCase() || 'r',
        aspf: text(pol, 'aspf').toLowerCase() || 'r'
      },
      rows: rows
    };
  }

  /**
   * Classify one row.
   *
   *   pass        DMARC passed: DKIM or SPF passed AND aligned
   *   misaligned  it authenticated - but as some OTHER domain, so DMARC still
   *               failed. This is almost always a legitimate service (a
   *               newsletter tool, a CRM, a helpdesk) sending as you without
   *               being set up to sign as you. Fixable, and the reason to read
   *               these reports at all.
   *   fail        nothing authenticated at all - forged, or badly broken
   */
  function classify(row) {
    if (row.policyEvaluated.dkim === 'pass' || row.policyEvaluated.spf === 'pass') { return 'pass'; }
    var rawPass = row.auth.dkim.some(function (d) { return d.result === 'pass'; }) ||
                  row.auth.spf.some(function (s) { return s.result === 'pass'; });
    return rawPass ? 'misaligned' : 'fail';
  }

  /**
   * Totals and the per-source breakdown, worst first. `authenticatedAs` lists
   * the domains a misaligned source DID pass for - which is what tells you
   * which service it is.
   */
  function summarise(report) {
    var total = 0, byClass = { pass: 0, misaligned: 0, fail: 0 }, byDisposition = {};
    var sources = {};

    report.rows.forEach(function (r) {
      var c = classify(r);
      total += r.count;
      byClass[c] += r.count;
      byDisposition[r.disposition] = (byDisposition[r.disposition] || 0) + r.count;

      var key = r.sourceIp + '|' + c;
      if (!sources[key]) {
        sources[key] = { sourceIp: r.sourceIp, class: c, count: 0, headerFrom: {}, authenticatedAs: {} };
      }
      var s = sources[key];
      s.count += r.count;
      s.headerFrom[r.headerFrom] = true;
      if (c !== 'pass') {
        r.auth.dkim.concat(r.auth.spf).forEach(function (a) {
          if (a.result === 'pass' && a.domain) { s.authenticatedAs[a.domain] = true; }
        });
      }
    });

    var order = { fail: 0, misaligned: 1, pass: 2 };
    var list = Object.keys(sources).map(function (k) {
      var s = sources[k];
      return { sourceIp: s.sourceIp, class: s.class, count: s.count,
               headerFrom: Object.keys(s.headerFrom), authenticatedAs: Object.keys(s.authenticatedAs) };
    }).sort(function (a, b) {
      if (order[a.class] !== order[b.class]) { return order[a.class] - order[b.class]; }
      return b.count - a.count;
    });

    return {
      total: total,
      pass: byClass.pass,
      misaligned: byClass.misaligned,
      fail: byClass.fail,
      passRate: total ? byClass.pass / total : null,
      byDisposition: byDisposition,
      sources: list
    };
  }

  /** Bytes or text in, parsed and summarised reports out (a zip can hold several). */
  function read(input, opts) {
    return extract(input, opts).then(function (xmls) {
      return xmls.map(function (x) {
        var r = parseReport(x);
        r.summary = summarise(r);
        return r;
      });
    });
  }

  return {
    read: read,
    extract: extract,
    parseReport: parseReport,
    summarise: summarise,
    classify: classify,
    parseXml: parseXml,
    zipEntries: zipEntries
  };
});
