/**
 * Nintendo's Pia session layer, ported to TypeScript from the vendored pokeldn Python (see each
 * module's own header for its source and what it dropped).
 *
 * Re-exported as namespaces, not a flat barrel: several modules share names for genuinely
 * different things (both `pia6.ts` and `connect.ts` build a `buildSessionJoin`/`SESSION_JOIN_REQUEST`
 * for different wire layouts — see `pia6.ts`'s `buildSessionJoinRetail` comment).
 */
export * as reliable from './reliable.ts';
export * as channelTable from './channelTable.ts';
export * as gameChannel from './gameChannel.ts';
export * as port2 from './port2.ts';
export * as streams from './streams.ts';
export * as pia6 from './pia6.ts';
export * as connect from './connect.ts';
export * as identity from './identity.ts';
export * as udp from './udp.ts';
