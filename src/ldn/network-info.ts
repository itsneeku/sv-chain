import { macEquals, ZERO_MAC, type MacAddress } from '../wire/index.ts';
import {
  SECURITY_MODE_PROD,
  ACCEPT_ALL,
  emptyParticipant,
  type ParticipantInfo,
} from './network.ts';
import type { NetworkId } from './network.ts';
import {
  ADVERTISE_FORMAT_AES_CTR,
  ADVERTISE_FORMAT_AES_GCM,
  ADVERTISE_FORMAT_PLAIN,
  emptyAdvertisementInfo,
  newAdvertisementFrame,
  type AdvertisementFrame,
} from './advertisement.ts';
import { SECURITY_MODE_SYSTEM_DEBUG } from './network.ts';
import type { KeyDerivationOverrides } from './key-derivation.ts';

export interface NetworkInfo {
  protocol: number;
  address: MacAddress;
  band: number;
  channel: number;
  localCommunicationId: bigint;
  sceneId: number;
  ssid: Uint8Array;
  version: number;
  serverRandom: Uint8Array;
  securityMode: number;
  appVersion: number;
  acceptPolicy: number;
  maxParticipants: number;
  numParticipants: number;
  participants: ParticipantInfo[];
  applicationData: Uint8Array;
  challenge: bigint;
  nonce: Uint8Array;
}

export function emptyNetworkInfo(protocol: number): NetworkInfo {
  return {
    protocol,
    address: ZERO_MAC,
    band: 0,
    channel: 0,
    localCommunicationId: 0n,
    sceneId: 0,
    ssid: new Uint8Array(16),
    version: 0,
    serverRandom: new Uint8Array(16),
    securityMode: SECURITY_MODE_PROD,
    appVersion: 0,
    acceptPolicy: ACCEPT_ALL,
    maxParticipants: 0,
    numParticipants: 0,
    participants: Array.from({ length: 8 }, () => emptyParticipant()),
    applicationData: new Uint8Array(0),
    challenge: 0n,
    nonce: new Uint8Array(0),
  };
}

export function isSameNetwork(a: NetworkInfo, b: NetworkInfo): boolean {
  if (!macEquals(a.address, b.address)) return false;
  if (a.band !== b.band) return false;
  if (a.channel !== b.channel) return false;
  if (a.localCommunicationId !== b.localCommunicationId) return false;
  if (a.sceneId !== b.sceneId) return false;
  if (!bytesEqual(a.ssid, b.ssid)) return false;
  if (a.version !== b.version) return false;
  if (!bytesEqual(a.serverRandom, b.serverRandom)) return false;
  if (a.securityMode !== b.securityMode) return false;
  return true;
}

export function parseAdvertisement(protocol: number, address: MacAddress, channel: number, band: number, frame: AdvertisementFrame): NetworkInfo {
  return {
    protocol,
    address,
    band,
    channel,
    localCommunicationId: frame.networkId.localCommunicationId,
    sceneId: frame.networkId.sceneId,
    ssid: frame.networkId.ssid,
    version: frame.version,
    serverRandom: frame.payload.serverRandom,
    securityMode: frame.payload.securityMode,
    appVersion: frame.payload.appVersion,
    acceptPolicy: frame.payload.stationAcceptPolicy,
    maxParticipants: frame.payload.maxParticipants,
    numParticipants: frame.payload.numParticipants,
    participants: frame.payload.participants,
    applicationData: frame.payload.applicationData,
    challenge: frame.payload.challenge,
    nonce: frame.nonce,
  };
}

export function buildAdvertisement(info: NetworkInfo): AdvertisementFrame {
  const networkId: NetworkId = {
    localCommunicationId: info.localCommunicationId,
    sceneId: info.sceneId,
    ssid: info.ssid,
  };

  const payload = {
    ...emptyAdvertisementInfo(),
    serverRandom: info.serverRandom,
    securityMode: info.securityMode,
    stationAcceptPolicy: info.acceptPolicy,
    appVersion: info.appVersion,
    band: info.band,
    channel: info.channel,
    maxParticipants: info.maxParticipants,
    numParticipants: info.numParticipants,
    participants: info.participants,
    applicationData: info.applicationData,
    challenge: info.challenge,
  };

  const frame: AdvertisementFrame = {
    ...newAdvertisementFrame(),
    networkId,
    version: info.version,
    nonce: info.nonce,
    payload,
  };

  frame.format = ADVERTISE_FORMAT_PLAIN;
  if (info.securityMode !== SECURITY_MODE_SYSTEM_DEBUG) {
    frame.format = info.protocol === 1 ? ADVERTISE_FORMAT_AES_CTR : ADVERTISE_FORMAT_AES_GCM;
  }

  return frame;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export interface ConnectNetworkParam {
  network: NetworkInfo;
  password: Uint8Array;
  name: Uint8Array;
  appVersion: number;
  platform: number;
  enableChallenge: boolean;
  deviceId: bigint;
  clientRandom: Uint8Array;
  keys: ReadonlyMap<string, Uint8Array>;
  dev: boolean;
  overrides: KeyDerivationOverrides;
}

export function checkConnectNetworkParam(param: ConnectNetworkParam): void {
  if (macEquals(param.network.address, ZERO_MAC)) throw new Error('network is invalid');
  if (![2, 3, 4].includes(param.network.version)) throw new Error('Network version not supported');
  if (param.keys.size === 0) throw new Error('keys are required');
}
