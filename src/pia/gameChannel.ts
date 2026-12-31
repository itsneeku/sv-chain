/**
 * The game's own reliable channel, protocol 0x7c: an eight-byte handler key and a body per message
 * (port of pokeldn's `ldn/game_channel.py`).
 *
 * Port 0 carries the game's messages; port 1 is the channel table (`./channelTable.ts`).
 */

import * as reliable from './reliable.ts';
import { concat } from './reliable.ts';

export const PROTOCOL = 0x7c;
export const HOST_PORT = 0;
export const JOINER_PORT = 1;
export const SEQUENCE_ID = 1;

export const KEY_SIZE = 8;

/** The message that opens a channel; a later update drops INITIALIZED (flags 0x07). */
export function buildOpen(payload: Uint8Array, sequenceId = SEQUENCE_ID, initialized = true): Uint8Array {
  const flags =
    reliable.FLAG_APPLICATION_DATA |
    reliable.FLAG_MESSAGE_START |
    reliable.FLAG_MESSAGE_END |
    (initialized ? reliable.FLAG_IS_INITIALIZED : 0);
  return concat(
    reliable.buildHeader(flags, sequenceId, payload.length, { lowestPending: sequenceId, streamId: 0 }),
    payload,
  );
}

/**
 * The one-entry acknowledgement: the id one past the sequence received, the window field at the
 * lowest pending id, a nine-byte header with no destination bitmap.
 */
export function buildAck(
  ackId: number,
  lowestPending = 1,
  stationIndex = 0,
  mask: Uint8Array = new Uint8Array(0),
): Uint8Array {
  const payload = reliable.buildAckPayload([{ streamId: stationIndex, ackId, field0x50: lowestPending, mask }]);
  return concat(
    reliable.buildHeader(0, reliable.ACK_SEQUENCE, payload.length, { lowestPending, streamId: 0 }),
    payload,
  );
}

/** `[key, body]` of a channel message's payload. */
export function splitMessage(payload: Uint8Array): [Uint8Array, Uint8Array] {
  return [payload.subarray(0, KEY_SIZE), payload.subarray(KEY_SIZE)];
}

/** A reliable message carrying `payload`; port 0: key and body, port 1: the table. */
export function buildPayloadMessage(payload: Uint8Array, sequenceId: number, flags?: number): Uint8Array {
  const f =
    flags ??
    (reliable.FLAG_APPLICATION_DATA |
      reliable.FLAG_MESSAGE_START |
      reliable.FLAG_MESSAGE_END |
      (sequenceId === 1 ? reliable.FLAG_IS_INITIALIZED : 0));
  return concat(reliable.buildHeader(f, sequenceId, payload.length, { lowestPending: sequenceId, streamId: 0 }), payload);
}

/** A channel message carrying `key` and `body` at `sequenceId`. */
export function buildMessage(key: Uint8Array, body: Uint8Array, sequenceId: number, flags?: number): Uint8Array {
  if (key.length !== KEY_SIZE) throw new RangeError(`a handler key is ${KEY_SIZE} bytes, not ${key.length}`);
  return buildPayloadMessage(concat(key, body), sequenceId, flags);
}
