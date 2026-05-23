import { useEffect, useState } from "react";
import { Loader2 } from "lucide-react";
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ReferenceLine,
  ResponsiveContainer,
  BarChart,
  Bar,
} from "recharts";

import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Input } from "@/components/ui/input";

import NetworkGraph from "../NetworkGraph";

import {
  simulateGame,
  type NetworkResponse,
  type SimulationResponse,
} from "@/api";

const STRATEGY_OPTIONS = [
  { value: "nash" as const, label: "Nash (optimale)" },
  { value: "random" as const, label: "Aléatoire uniforme" },
  { value: "fixed" as const, label: "Fixe (une seule action)" },
  { value: "proportional" as const, label: "Proportionnelle à la valeur" },
];

interface Props {
  network: NetworkResponse;
}

export default function SimulationTab({ network }: Props) {
  const [strategy, setStrategy] = useState<
    "nash" | "random" | "fixed" | "proportional"
  >("nash");

  const [nRounds, setNRounds] = useState("1000");
  const [seed, setSeed] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<SimulationResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [currentRoundIndex, setCurrentRoundIndex] = useState(0);
  const [attackedNode, setAttackedNode] =
    useState<string | number | null>(null);
  const [defendedNode, setDefendedNode] =
    useState<string | number | null>(null);
  const [attackSuccess, setAttackSuccess] =
    useState<boolean | null>(null);
  const [isAnimating, setIsAnimating] = useState(false);

  const handleSimulate = async () => {
    setLoading(true);
    setError(null);
    setIsAnimating(false);
    setAttackedNode(null);
    setDefendedNode(null);
    setAttackSuccess(null);
    setCurrentRoundIndex(0);

    try {
      const res = await simulateGame({
        nodes: network.nodes,
        edges: network.edges,
        budget_attacker: network.config.budget_attacker,
        budget_defender: network.config.budget_defender,
        strategy,
        n_rounds: Number(nRounds) || 1000,
        seed: seed ? Number(seed) : null,
        attack_type: "malware",
        defense_type: "firewall",
      });

      setResult(res);
    } catch (err) {
      console.error(err);
      setError("Erreur lors de la simulation.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!result || !result.rounds || !isAnimating) return;

    let index = 0;

    const interval = setInterval(() => {
      const round = result.rounds[index];

      if (!round) {
        clearInterval(interval);
        setIsAnimating(false);
        return;
      }

      const attack = network.nodes[round.attacker_action]?.id ?? null;
      const defense = network.nodes[round.defender_action]?.id ?? null;

      const success =
        round.attacker_action !== round.defender_action;

      setAttackedNode(attack);
      setDefendedNode(defense);
      setAttackSuccess(success);
      setCurrentRoundIndex(index);

      index++;

      if (index >= result.rounds.length || index >= 20) {
        clearInterval(interval);
        setIsAnimating(false);
      }
    }, 1000);

    return () => clearInterval(interval);
  }, [result, isAnimating, network.nodes]);

  const convergenceData = result
    ? result.rounds.map((r) => ({
        round: r.t + 1,
        moyenne: r.cumulative_payoff / (r.t + 1),
      }))
    : [];

  const histogramData = result
    ? Object.entries(result.payoff_distribution).map(([bin, count]) => ({
        bin,
        count,
      }))
    : [];

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>Simulation Monte Carlo</CardTitle>
        </CardHeader>

        <CardContent className="space-y-4">
          <div className="space-y-2">
            <Label>Stratégie du défenseur</Label>

            <div className="grid grid-cols-2 gap-2">
              {STRATEGY_OPTIONS.map((opt) => (
                <button
                  key={opt.value}
                  onClick={() => setStrategy(opt.value)}
                  className={`rounded-md border px-3 py-2 text-left text-sm ${
                    strategy === opt.value
                      ? "border-black bg-gray-100 font-medium"
                      : "border-gray-300"
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>

          <div className="flex gap-3">
            <div className="flex-1">
              <Label>Rounds</Label>

              <Input
                type="number"
                value={nRounds}
                onChange={(e) => setNRounds(e.target.value)}
              />
            </div>

            <div className="flex-1">
              <Label>Seed</Label>

              <Input
                type="number"
                value={seed}
                onChange={(e) => setSeed(e.target.value)}
              />
            </div>
          </div>

          <Button
            className="w-full"
            onClick={handleSimulate}
            disabled={loading}
          >
            {loading ? (
              <>
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                Simulation...
              </>
            ) : (
              "Lancer la simulation"
            )}
          </Button>

          <Button
            className="w-full"
            variant="outline"
            disabled={!result || isAnimating}
            onClick={() => {
              setCurrentRoundIndex(0);
              setAttackedNode(null);
              setDefendedNode(null);
              setAttackSuccess(null);
              setIsAnimating(true);
            }}
          >
            ▶️ Mode Animation / Pas à pas
          </Button>

          {error && (
            <p className="text-red-500 text-sm">{error}</p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Visualisation du réseau</CardTitle>
        </CardHeader>

        <CardContent>
          <NetworkGraph
            data={network}
            attackedNode={attackedNode}
            defendedNode={defendedNode}
            attackSuccess={attackSuccess}
          />
        </CardContent>
      </Card>

      {(isAnimating || attackedNode !== null || defendedNode !== null) && (
        <Card>
          <CardContent className="py-4">
            <div className="text-center space-y-2">
              <p className="text-lg font-bold">
                Round {currentRoundIndex + 1}
              </p>

              <p className="text-sm text-muted-foreground">
                🔴 Nœud attaqué :{" "}
                {attackedNode !== null ? `N${attackedNode}` : "-"}
              </p>

              <p className="text-sm text-muted-foreground">
                🟢 Nœud défendu :{" "}
                {defendedNode !== null ? `N${defendedNode}` : "-"}
              </p>

              <p
                className={`font-semibold ${
                  attackSuccess
                    ? "text-red-500"
                    : "text-green-500"
                }`}
              >
                {attackSuccess
                  ? "Attaque réussie"
                  : "Attaque bloquée"}
              </p>
            </div>
          </CardContent>
        </Card>
      )}

      {result && (
        <>
          <Card>
            <CardHeader>
              <CardTitle>Convergence</CardTitle>
            </CardHeader>

            <CardContent>
              <ResponsiveContainer width="100%" height={300}>
                <LineChart data={convergenceData}>
                  <CartesianGrid strokeDasharray="3 3" />
                  <XAxis dataKey="round" />
                  <YAxis />
                  <Tooltip />
                  <Legend />

                  <ReferenceLine
                    y={result.theoretical_value}
                    stroke="green"
                    strokeDasharray="5 5"
                  />

                  <Line
                    type="monotone"
                    dataKey="moyenne"
                    stroke="#2563eb"
                    dot={false}
                  />
                </LineChart>
              </ResponsiveContainer>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Distribution</CardTitle>
            </CardHeader>

            <CardContent>
              <ResponsiveContainer width="100%" height={250}>
                <BarChart data={histogramData}>
                  <CartesianGrid strokeDasharray="3 3" />
                  <XAxis dataKey="bin" />
                  <YAxis />
                  <Tooltip />
                  <Bar dataKey="count" fill="#2563eb" />
                </BarChart>
              </ResponsiveContainer>
            </CardContent>
          </Card>
        </>
      )}
    </div>
  );
}