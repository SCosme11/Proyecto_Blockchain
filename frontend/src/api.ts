// Typed client for the C++ node's REST API.

export type Category = 'LOW' | 'MEDIUM' | 'HIGH';
export type Decision = 'APPROVED' | 'REJECTED';

export interface Config {
  rules_version: string;
  rules_hash: string;
  rules: {
    artifact_type_risk: Record<string, number>;
    thresholds: { high: number; low: number };
    weights: Record<string, number>;
    [k: string]: unknown;
  };
  tx_version: string;
  initial_stake: number;
  max_tx_per_block: number;
  min_nodes: number;
  max_nodes: number;
  min_difficulty_hex_zeros: number;
  max_difficulty_hex_zeros: number;
  quorum_numerator: number;
  quorum_denominator: number;
  block_reward: number;
  pos_reward: number;
  tx_value: number;
  reward_confirmations: number;
  timestamp_skew_ms: number;
}

export interface Stats {
  work_total: number;
  low: number;
  medium: number;
  high: number;
  pending_review: number;
  mempool: number;
  confirmed: number;
  height: number;
  auditors: number;
  nodes: number;
  total_stake: number;
  consensus_running: boolean;
  consensus_mode: 'pow' | 'pos' | '';
}

export interface Metrics {
  self_confidence: number;
  tests_passed_ratio: number;
  lines_changed: number;
  has_external_side_effects: boolean;
}

export interface WorkItem {
  id: number;
  agent_name: string;
  artifact_type: string;
  filename: string;
  size_bytes: number;
  work_hash: string;
  metrics: Metrics;
  score: string;
  category: Category;
  reasons: string[];
  rules_version: string;
  rules_hash: string;
  status: string;
  created_at: string;
  tx_id: string | null;
  decision: Decision | null;
  block_height: number | null;
  auditor_name: string | null;
  breakdown?: Record<string, { signal: number; weight: number }>;
}

export interface Tx {
  tx_id: string;
  work_item_id: number;
  canonical: string;
  signature: string;
  decision: Decision;
  comment: string;
  timestamp_ms: number;
  status: 'mempool' | 'confirmed';
  block_height: number | null;
  auditor: { id: number; name: string; fingerprint: string };
  work: { agent_name: string; artifact_type: string; filename: string; work_hash: string; score: string };
  signature_valid?: boolean;
  tx_id_valid?: boolean;
}

export interface Vote {
  validator: string;
  signature: string;
  stake: number;
}

export interface Block {
  height: number;
  hash: string;
  prev_hash: string;
  merkle_root: string;
  timestamp_ms: number;
  mode: 'pow' | 'pos';
  nonce: number;
  difficulty_hex_zeros: number;
  proposer: string;
  proposer_signature: string;
  quorum_stake: number;
  total_stake: number;
  tx_count: number;
  header_preimage: string;
  votes?: Vote[];
  transactions?: Tx[];
}

export interface NodeInfo {
  id: number;
  name: string;
  fingerprint: string;
  stake: number;
  locked: number;
  balance: number;
  active: boolean;
  slashed: boolean;
  dishonest: boolean;
  blocks_proposed: number;
}

export interface NodeSyncStatus {
  node_id: number;
  name: string;
  height: number;
  hash: string;
  synced: boolean;
  valid: boolean;
  chain_length: number;
  note: string | null;
}

export interface ChainDelivery {
  accepted: boolean;
  reason: string;
  nodes: NodeSyncStatus[];
}

export interface Reward {
  height: number;
  miner: string;
  confirmed: boolean;
  amount: number;
  confirmations: number;
  remaining_confirmations: number;
}

export interface LogEvent {
  type: string;
  message: string;
  created_at: string;
}

export interface MinerLive {
  name: string;
  nonce: number;
  attempts: number;
  last_hash: string | null;
  status: 'idle' | 'mining' | 'winner' | 'late' | 'stale';
}

export interface ValidatorLive {
  name: string;
  stake: number;
  bet: number;
  in_pool: boolean;
  simulated_absent: boolean;
  dishonest: boolean;
  status: 'idle' | 'voting' | 'voted' | 'abstained' | 'against';
  signature: string | null;
}

export interface ConsensusResult {
  outcome: 'sealed' | 'no_quorum' | 'rejected' | 'cancelled' | 'error';
  proposer?: string;
  height?: number;
  hash?: string;
  nonce?: number;
  quorum_stake?: number;
  total_stake?: number;
  tx_count?: number;
  attempts?: number;
  reward?: number;
  error?: string;
}

export interface AttemptLogEntry {
  attempt: number;
  proposer: string;
  dishonest: boolean;
  quorum_stake: number;
  total_stake: number;
  outcome: 'sealed' | 'rejected' | 'rejected_retry' | 'no_quorum';
}

export interface ConsensusSnapshot {
  round: number;
  running: boolean;
  mode: 'pow' | 'pos' | '';
  phase: string;
  phase_log: { phase: string; at_ms: number }[];
  seed: string;
  height: number;
  prev_hash: string;
  tx_ids: string[];
  elapsed_ms: number;
  result: ConsensusResult | null;
  // mode === 'pow'
  miners?: MinerLive[];
  // mode === 'pos'
  proposer?: string;
  attempt?: number;
  total_stake?: number;
  quorum_threshold?: number;
  quorum_stake?: number;
  attempts_log?: AttemptLogEntry[];
  vote_window_ms?: number;
  validators?: ValidatorLive[];
}

export interface Round {
  id: number;
  mode: 'pow' | 'pos';
  attempt: number;
  proposer: string | null;
  participants: { validator: string; stake: number; attempts?: number; vote: string }[];
  block_height: number | null;
  quorum_stake: number;
  total_stake: number;
  duration_ms: number;
  outcome: string;
}

export interface ChainVerification {
  ok: boolean;
  height: number;
  first_bad_height: number | null;
  blocks: { height: number; hash: string; ok: boolean; errors: string[] }[];
}

export interface ProposeParams {
  mode: 'pow' | 'pos';
  nodes: number;
  difficulty_hex_zeros?: number;
  abstain?: number;
  punishment_rule?: 'A' | 'B';
  alpha?: number;
  validators?: number;
  bet_pct?: number;
  bets?: Record<string, number>;
  vote_window_ms?: number;
  seed?: number;
}

export class ApiError extends Error {
  constructor(message: string, public status: number, public details?: unknown) {
    super(message);
  }
}

export interface ZkProofBody {
  R: string;
  s: string;
  challenge: string;
}

export interface ZkVerdict {
  valid: boolean;
  reason: string;
  auditor: string;
  transcript: { context: string; R: string; c: string; s: string };
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  // The node only accepts POSTs declared as JSON (a cross-site form cannot send that without a
  // CORS preflight, which the node never approves), so every POST carries a JSON body.
  const payload = method === 'POST' ? JSON.stringify(body ?? {}) : undefined;
  const res = await fetch(path, {
    method,
    headers: payload !== undefined ? { 'Content-Type': 'application/json' } : undefined,
    body: payload,
  });
  const text = await res.text();
  let data: any = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    /* non-JSON error page */
  }
  if (!res.ok) {
    const fallback = res.status === 413 ? 'the upload is too large for the node (limit 25 MiB per request)' : `HTTP ${res.status}`;
    throw new ApiError(data?.error ?? fallback, res.status, data?.details);
  }
  return data as T;
}

export const api = {
  config: () => request<Config>('GET', '/api/config'),
  stats: () => request<Stats>('GET', '/api/stats'),

  submitWork: (body: {
    agent_name: string;
    artifact_type: string;
    filename: string;
    content_b64?: string;
    content_text?: string;
    metrics: Metrics;
  }) => request<WorkItem>('POST', '/api/work', body),
  work: (category?: Category) => request<WorkItem[]>('GET', `/api/work${category ? `?category=${category}` : ''}`),
  workContent: (id: number) =>
    request<{ filename: string; work_hash: string; content_b64: string }>('GET', `/api/work/${id}/content`),
  reviewQueue: () => request<WorkItem[]>('GET', '/api/review-queue'),

  zkChallenge: () => request<{ challenge: string; expires_in_ms: number; domain: string }>('POST', '/api/zk/challenge'),
  registerAuditor: (name: string, public_key_spki: string, zk_proof: ZkProofBody) =>
    request<{ id: number; name: string; fingerprint: string; zk: { verified: boolean; context: string; c: string } }>(
      'POST',
      '/api/auditors',
      { name, public_key_spki, zk_proof },
    ),
  auditorByFingerprint: (fpr: string) =>
    request<{ id: number; name: string; fingerprint: string; zk_proof: boolean }>('GET', `/api/auditors/by-fingerprint/${fpr}`),
  proveIdentity: (auditorId: number, zk_proof: ZkProofBody) =>
    request<ZkVerdict>('POST', `/api/auditors/${auditorId}/prove`, { zk_proof }),

  submitTx: (body: {
    work_item_id: number;
    auditor_id: number;
    decision: Decision;
    comment: string;
    timestamp_ms: number;
    signature: string;
    canonical: string;
  }) => request<Tx>('POST', '/api/transactions', body),
  mempool: () => request<Tx[]>('GET', '/api/mempool'),

  nodes: () => request<NodeInfo[]>('GET', '/api/nodes'),
  provisionNodes: (count: number, stake: number) => request<NodeInfo[]>('POST', '/api/nodes', { count, stake }),
  adjustStake: (id: number, delta: number) => request<NodeInfo[]>('POST', `/api/nodes/${id}/stake`, { delta }),
  setDishonest: (id: number, dishonest: boolean) =>
    request<NodeInfo[]>('POST', `/api/nodes/${id}/dishonest`, { dishonest }),
  nodesSync: () => request<NodeSyncStatus[]>('GET', '/api/nodes/sync'),
  resyncNode: (id: number) => request<ChainDelivery>('POST', `/api/nodes/${id}/resync`),
  receiveChain: (id: number, kind: 'valid' | 'shorter' | 'tampered') =>
    request<ChainDelivery>('POST', `/api/nodes/${id}/receive-chain`, { kind }),
  rewards: () => request<Reward[]>('GET', '/api/rewards'),
  claimReward: (height: number) =>
    request<{ height: number; miner: string; amount: number; credited: boolean }>('POST', `/api/rewards/${height}/claim`),
  events: () => request<LogEvent[]>('GET', '/api/events'),

  propose: (p: ProposeParams) => request<ConsensusSnapshot>('POST', '/api/consensus/propose', p),
  vote: (validator: string, vote: 'yes' | 'no') =>
    request<{ accepted: boolean; message: string }>('POST', '/api/consensus/vote', { validator, vote }),
  stopConsensus: () => request<unknown>('POST', '/api/consensus/stop'),
  consensusStatus: () => request<ConsensusSnapshot>('GET', '/api/consensus/status'),
  rounds: () => request<Round[]>('GET', '/api/rounds'),

  blocks: () => request<Block[]>('GET', '/api/blocks'),
  block: (h: number) => request<Block>('GET', `/api/blocks/${h}`),
  verify: () => request<ChainVerification>('GET', '/api/chain/verify'),

  tamper: (
    kind:
      | 'tx_decision'
      | 'comment'
      | 'artifact'
      | 'validator_signature'
      | 'node_copy'
      | 'reward_amount'
      | 'intermediate_block'
      | 'block_hash'
      | 'zk_proof',
  ) => request<{ kind: string; target: string; change: string }>('POST', '/api/demo/tamper', { kind }),
  restore: () =>
    request<{ restored: number; failed: { node_id: number; reason: string }[] }>('POST', '/api/demo/restore'),
  reset: () => request<unknown>('POST', '/api/demo/reset'),
};
