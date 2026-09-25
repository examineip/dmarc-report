"""Build the test archives with Python's zipfile and gzip - an independent
producer, so the zip reader is tested against archives it did not write.

Every address uses the RFC 5737 documentation ranges and every domain is under
.example or .test: the reports are SYNTHETIC. No real report is used.

    python tests/make-fixtures.py
"""
import gzip
import io
import pathlib
import struct
import zipfile

HERE = pathlib.Path(__file__).parent / "fixtures"
HERE.mkdir(exist_ok=True)

REPORT = """<?xml version="1.0" encoding="UTF-8"?>
<!-- synthetic aggregate report: documentation IPs, .example domains -->
<feedback>
  <report_metadata>
    <org_name>Receiver &amp; Co</org_name>
    <email>dmarc@receiver.example</email>
    <report_id><![CDATA[rep-<42>]]></report_id>
    <date_range><begin>1758672000</begin><end>1758758399</end></date_range>
  </report_metadata>
  <policy_published>
    <domain>shop.example</domain><adkim>r</adkim><aspf>r</aspf>
    <p>quarantine</p><sp>reject</sp><pct>100</pct>
  </policy_published>
  <record>
    <row>
      <source_ip>192.0.2.10</source_ip><count>120</count>
      <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated>
    </row>
    <identifiers><header_from>shop.example</header_from></identifiers>
    <auth_results>
      <dkim><domain>shop.example</domain><selector>s1</selector><result>pass</result></dkim>
      <spf><domain>shop.example</domain><result>pass</result></spf>
    </auth_results>
  </record>
  <record>
    <row>
      <source_ip>198.51.100.25</source_ip><count>40</count>
      <policy_evaluated><disposition>quarantine</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated>
    </row>
    <identifiers><header_from>shop.example</header_from><envelope_from>bounce.newsletter-tool.example</envelope_from></identifiers>
    <auth_results>
      <dkim><domain>newsletter-tool.example</domain><selector>nt1</selector><result>pass</result></dkim>
      <spf><domain>bounce.newsletter-tool.example</domain><result>pass</result></spf>
    </auth_results>
  </record>
  <record>
    <row>
      <source_ip>203.0.113.66</source_ip><count>7</count>
      <policy_evaluated><disposition>quarantine</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated>
    </row>
    <identifiers><header_from>shop.example</header_from></identifiers>
    <auth_results>
      <spf><domain>shop.example</domain><result>softfail</result></spf>
    </auth_results>
  </record>
  <record>
    <row>
      <source_ip>192.0.2.11</source_ip><count>3</count>
      <policy_evaluated>
        <disposition>none</disposition><dkim>fail</dkim><spf>fail</spf>
        <reason><type>forwarded</type><comment>list</comment></reason>
      </policy_evaluated>
    </row>
    <identifiers><header_from>shop.example</header_from></identifiers>
    <auth_results>
      <dkim><domain>shop.example</domain><selector>s1</selector><result>fail</result></dkim>
    </auth_results>
  </record>
</feedback>
"""

# DMARCbis-style: default namespace AND a prefixed element, to prove the reader
# goes by local name.
NAMESPACED = """<?xml version="1.0"?>
<feedback xmlns="urn:ietf:params:xml:ns:dmarc-2.0" xmlns:x="urn:ietf:params:xml:ns:dmarc-2.0">
  <report_metadata><org_name>NS Receiver</org_name><report_id>ns-1</report_id>
    <date_range><begin>1758672000</begin><end>1758758399</end></date_range></report_metadata>
  <policy_published><domain>shop.example</domain><p>reject</p></policy_published>
  <x:record><row><source_ip>192.0.2.10</source_ip><count>5</count>
    <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row>
    <identifiers><header_from>shop.example</header_from></identifiers>
    <auth_results><dkim><domain>shop.example</domain><result>pass</result></dkim></auth_results></x:record>
</feedback>
"""

def write(name, data):
    (HERE / name).write_bytes(data)
    print("  %-26s %6d bytes" % (name, len(data)))

class Unseekable(io.RawIOBase):
    """A write-only stream zipfile cannot seek in, so it has to write zero
    sizes in each local header and a data descriptor after the data."""
    def __init__(self):
        self.buf = bytearray()
    def writable(self):
        return True
    def write(self, b):
        self.buf += b
        return len(b)
    def seekable(self):
        return False

def zip_bytes(files, method=zipfile.ZIP_DEFLATED, stream=False):
    if stream:
        s = Unseekable()
        with zipfile.ZipFile(s, "w", method) as z:
            for n, t in files:
                with z.open(n, "w") as f:
                    f.write(t.encode("utf-8"))
        return bytes(s.buf)
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", method) as z:
        for n, t in files:
            z.writestr(n, t)
    return b.getvalue()

print("writing tests/fixtures:")
write("report.xml", REPORT.encode("utf-8"))
write("report.xml.gz", gzip.compress(REPORT.encode("utf-8"), mtime=0))
write("deflated.zip", zip_bytes([("receiver.example!shop.example!1758672000!1758758399.xml", REPORT)]))
write("stored.zip", zip_bytes([("report.xml", REPORT)], method=zipfile.ZIP_STORED))
streamed = zip_bytes([("report.xml", REPORT)], stream=True)
write("streamed.zip", streamed)
write("two-reports.zip", zip_bytes([("readme.txt", "not a report"), ("a.xml", REPORT), ("b.xml", NAMESPACED)]))
write("utf8-name.zip", zip_bytes([("rapport-été.xml", REPORT)]))
write("no-xml.zip", zip_bytes([("readme.txt", "no report in here")]))
write("namespaced.xml", NAMESPACED.encode("utf-8"))

# confirm the streamed archive really has the shape it is meant to test
flags, csize = struct.unpack_from("<H", streamed, 6)[0], struct.unpack_from("<I", streamed, 18)[0]
assert flags & 0x08, "streamed.zip should set the data-descriptor flag"
assert csize == 0, "streamed.zip should carry a zero size in its local header"
print("streamed.zip: data-descriptor flag set, local-header size 0 - as intended")
