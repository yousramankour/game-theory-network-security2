import axios from "axios";

export type AttackType = "DDoS" | "malware" | "phishing";
export type DefenseType = "firewall" | "IDS";

export interface NetworkConfig {
  n_nodes: number;
  budget_attacker: number;
  budget_defender: number;
  seed?: number | null;
}

export interface Node {
  id: number;
  value: number;
  x: number;
  y: number;
  layer: "DMZ" | "core" | "user";
}

export interface Edge {
  source: number;
  target: number;
}

export interface NetworkResponse {
  nodes: Node[];
  edges: Edge[];
  config: NetworkConfig;
}

export interface PayoffMatrixRequest {
  nodes: Node[];
  edges: Edge[];
  budget_attacker: number;
  budget_defender: number;
  attack_type: AttackType;
  defense_type: DefenseType;
}

export interface NashResult {
  payoff_matrix: number[][];
  action_labels_attacker: string[];
  action_labels_defender: string[];
  attacker_strategy: number[];
  defender_strategy: number[];
  game_value: number;
  support_attacker: number[];
  support_defender: number[];
  indifference_equations: string[];
  has_pure_equilibrium: boolean;
  pure_equilibria: [number, number][];

  strategies_eliminees?: {
    attacker: string[];
    defender: string[];
  };
  is_robust?: boolean;
  indifference_check?: {
    attacker: number[];
    defender: number[];
  };
  valeur_securite_attaquant?: number;
  valeur_securite_defenseur?: number;
  minimax_gap?: number;
  best_response_attacker?: number;
  best_response_defender?: number;
  attack_type?: string;
  defense_type?: string;
}

export interface RoundResult {
  t: number;
  attacker_action: number;
  defender_action: number;
  payoff: number;
  cumulative_payoff: number;
}

export interface SimulationRequest {
  nodes: Node[];
  edges: Edge[];
  budget_attacker: number;
  budget_defender: number;
  strategy: "nash" | "random" | "fixed" | "proportional";
  n_rounds: number;
  seed?: number | null;
  attack_type: AttackType;
  defense_type: DefenseType;
}

export interface SimulationResponse {
  strategy_used: string;
  rounds: RoundResult[];
  empirical_mean: number;
  theoretical_value: number;
  std_deviation: number;
  confidence_interval_95: [number, number];
  payoff_distribution: Record<string, number>;
}

export interface ComparisonRequest {
  nodes: Node[];
  edges: Edge[];
  budget_attacker: number;
  budget_defender: number;
  n_rounds: number;
  seed?: number | null;
  attack_type: AttackType;
  defense_type: DefenseType;
}

export interface StrategyComparison {
  name: string;
  mean_loss: number;
  std: number;
  cumulative_losses: number[];
  gain_vs_nash_percent: number;
}

export interface ComparisonResponse {
  strategies: StrategyComparison[];
}

const client = axios.create({
  baseURL: "http://localhost:8000",
});

export async function generateNetwork(
  config: NetworkConfig
): Promise<NetworkResponse> {
  const { data } = await client.post<NetworkResponse>("/api/generate", config);
  return data;
}

export async function solveNash(
  request: PayoffMatrixRequest
): Promise<NashResult> {
  const { data } = await client.post<NashResult>("/api/solve", request);
  return data;
}

export async function simulateGame(
  request: SimulationRequest
): Promise<SimulationResponse> {
  const { data } = await client.post<SimulationResponse>("/api/simulate", request);
  return data;
}

export async function compareStrategies(
  request: ComparisonRequest
): Promise<ComparisonResponse> {
  const { data } = await client.post<ComparisonResponse>("/api/compare", request);
  return data;
}