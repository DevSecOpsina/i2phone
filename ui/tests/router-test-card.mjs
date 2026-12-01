import { DEMO_CARD, DEMO_CARD_CODE } from '../demo-card.js';

// The router endpoints are explicit so the assertions do not depend on the sealed demo card.
export const CARD = {
  ...DEMO_CARD,
  cardCode: DEMO_CARD_CODE,
  forwarderUrl: 'wss://203-0-113-7.sslip.io/stream',
  forwarderCapability: 'A'.repeat(43),
  snapshotUrl: 'https://203-0-113-7.sslip.io/snapshot.tar.gz',
  snapshotSha256: 'AB'.repeat(32),
};
