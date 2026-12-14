// @kpstreams/pq — post-quantum preview layer for KPS (docs/pq-preview.md).
// Unstable wire format: a preview, not a release.

export { dial, upgradeClient } from './conn.js'
export type { PqDialOptions } from './conn.js'
export { commitmentCN, expandLabel, checkCertificate, ClientHandshake, PqError, TRANSPORT_WEBRTC, TRANSPORT_QUIC } from './handshake.js'
export { streamKeys, RecordCipher, ReplayWindow } from './record.js'
export { parseAddress, formatAddress } from '@kpstreams/core'
export type { Connection, Stream, KpsErrorCode, KpsReason } from '@kpstreams/core'
