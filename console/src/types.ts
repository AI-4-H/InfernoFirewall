export interface Me {
  principal: { id: string; name: string; kind: string; teams: string[] };
  tenant: string;
  roles: { view: boolean; manage: boolean; payload: boolean };
  can_block: boolean;
  bundle: string | null;
  mode: "enforce" | "shadow";
}

export interface UserKey {
  id: string;
  principal_id: string;
  name: string;
  prefix: string;
  created_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
  expires_at: string | null;
  expired: boolean;
  current: boolean;
}

export interface ManagedUser {
  id: string;
  name: string;
  kind: "user" | "service";
  teams: string[];
  created_at: string;
  roles: Me["roles"];
  keys: UserKey[];
}

export interface Decision {
  id: string;
  node: string;
  seq: number;
  at: string;
  at_us: number;
  cursor: string;
  session: string;
  kind: string;
  verdict: string;
  reason_code: string | null;
  reason: string | null;
  principal: { id: string; name: string | null } | null;
  tool: string | null;
  model: string | null;
  decided_by: string | null;
  policy: { code: string; verdict: string; determining: string[] } | null;
  shadow: { would_be: string; code: string; message: string } | null;
  rules_fired: string[];
  scores: Record<string, number>;
  bundle_hash: string | null;
  latency_us: number | null;
  approval_id: string | null;
  args_hash: string | null;
  // detail only
  facts?: any;
  stage_latency?: Record<string, number>;
  policy_texts?: { id: string; cedar: string }[];
  session_taint?: string[];
  record_hash?: string | null;
}

export interface Filter {
  verdict: string;
  kind: string;
  tool: string;
  principal: string;
  session: string;
  rule: string;
  shadowed: string; // "", "true", "false"
}

export const emptyFilter: Filter = { verdict: "", kind: "", tool: "", principal: "", session: "", rule: "", shadowed: "" };
