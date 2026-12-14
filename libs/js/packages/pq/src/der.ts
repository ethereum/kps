// Just enough DER to apply the PQ certificate rules: find the TBSCertificate's
// Issuer and Subject, require them byte-identical, and require the Subject to
// be exactly one RDN holding exactly one CommonName. Throws on anything else.

interface Tlv { tag: number; start: number; contentStart: number; end: number }

function readTlv(b: Uint8Array, pos: number, limit: number): Tlv {
  if (pos + 2 > limit) throw new Error('malformed certificate')
  const tag = b[pos]
  if ((tag & 0x1f) === 0x1f) throw new Error('malformed certificate')
  let len = b[pos + 1]
  let p = pos + 2
  if (len & 0x80) {
    const n = len & 0x7f
    if (n === 0 || n > 3 || p + n > limit) throw new Error('malformed certificate')
    len = 0
    for (let i = 0; i < n; i++) len = (len << 8) | b[p + i]
    p += n
  }
  if (p + len > limit) throw new Error('malformed certificate')
  return { tag, start: pos, contentStart: p, end: p + len }
}

function children(b: Uint8Array, t: Tlv): Tlv[] {
  const out: Tlv[] = []
  let p = t.contentStart
  while (p < t.end) {
    const c = readTlv(b, p, t.end)
    out.push(c)
    p = c.end
  }
  return out
}

const SEQUENCE = 0x30
const SET = 0x31
const OID = 0x06
const OID_CN = [0x55, 0x04, 0x03]
const PRINTABLE_STRING = 0x13
const UTF8_STRING = 0x0c

/** Returns the certificate's CN, enforcing the PQ Subject/Issuer rules. */
export function parseCertSubjectCN(der: Uint8Array): string {
  const cert = readTlv(der, 0, der.length)
  if (cert.tag !== SEQUENCE || cert.end !== der.length) throw new Error('malformed certificate')
  const [tbs] = children(der, cert)
  if (!tbs || tbs.tag !== SEQUENCE) throw new Error('malformed certificate')
  const f = children(der, tbs)
  let i = 0
  if (f[i]?.tag === 0xa0) i++ // [0] version
  // serial, signature, issuer, validity, subject
  const issuer = f[i + 2]
  const subject = f[i + 4]
  if (!issuer || !subject || issuer.tag !== SEQUENCE || subject.tag !== SEQUENCE) {
    throw new Error('malformed certificate')
  }
  const issuerBytes = der.subarray(issuer.start, issuer.end)
  const subjectBytes = der.subarray(subject.start, subject.end)
  if (issuerBytes.length !== subjectBytes.length || issuerBytes.some((x, k) => x !== subjectBytes[k])) {
    throw new Error('certificate Issuer differs from Subject')
  }
  const rdns = children(der, subject)
  if (rdns.length !== 1 || rdns[0].tag !== SET) throw new Error('certificate Subject is not exactly one CommonName')
  const atvs = children(der, rdns[0])
  if (atvs.length !== 1 || atvs[0].tag !== SEQUENCE) throw new Error('certificate Subject is not exactly one CommonName')
  const [oid, value, extra] = children(der, atvs[0])
  if (!oid || !value || extra || oid.tag !== OID) throw new Error('certificate Subject is not exactly one CommonName')
  const oidBytes = der.subarray(oid.contentStart, oid.end)
  if (oidBytes.length !== 3 || OID_CN.some((x, k) => x !== oidBytes[k])) {
    throw new Error('certificate Subject is not exactly one CommonName')
  }
  if (value.tag !== PRINTABLE_STRING && value.tag !== UTF8_STRING) throw new Error('certificate CN has an unexpected string type')
  return new TextDecoder('utf-8', { fatal: true }).decode(der.subarray(value.contentStart, value.end))
}
