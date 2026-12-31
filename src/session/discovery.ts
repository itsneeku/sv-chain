/** Picking a Union Circle (or other scene) lobby out of a scan. */
import { COMM_ID_SCARLET, COMM_ID_VIOLET, linkCode, type NetworkInfo } from '../ldn/index.ts';

export const UNION_CIRCLE_SCENE = 5;
export const LINK_TRADE_SCENE = 4;
export const DEFAULT_COMM_IDS: readonly bigint[] = [COMM_ID_SCARLET, COMM_ID_VIOLET];

export interface SelectTargetOptions {
  commIds?: readonly bigint[];
  sceneId?: number;
  /** A link code to require, or "" (default) to accept a lobby with none. */
  code?: string;
}

/** The first scanned network matching `options`, or `undefined`. */
export function selectTarget(networks: readonly NetworkInfo[], options: SelectTargetOptions = {}): NetworkInfo | undefined {
  const commIds = new Set(options.commIds ?? DEFAULT_COMM_IDS);
  const sceneId = options.sceneId ?? UNION_CIRCLE_SCENE;
  const code = options.code ?? '';
  return networks.find((network) => {
    if (!commIds.has(network.localCommunicationId)) return false;
    if (network.sceneId !== sceneId) return false;
    if (network.numParticipants >= network.maxParticipants) return false;
    if (code && linkCode(network.applicationData) !== code) return false;
    return true;
  });
}
