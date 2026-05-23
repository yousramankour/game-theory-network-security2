import { useRef, useState } from "react";
import { Loader2 } from "lucide-react";
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer,
} from "recharts";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Input } from "@/components/ui/input";
import {
  compareStrategies,
  type NetworkResponse,
  type ComparisonResponse,
} from "@/api";

const STRAT_COLORS: Record<string, string> = {
  "Nash (optimale)": "#22c55e",
  Proportionnelle: "#eab308",
  "Aléatoire uniforme": "#f97316",
  "Fixe (minimax pur)": "#dc2626",
};

const STRAT_ICONS: Record<string, string> = {
  "Nash (optimale)": "🟢",
  Proportionnelle: "🟡",
  "Aléatoire uniforme": "🟠",
  "Fixe (minimax pur)": "🔴",
};

interface Props {
  network: NetworkResponse;
}

function generateConclusion(result: ComparisonResponse): string {
  const sorted = [...result.strategies].sort((a, b) => a.mean_loss - b.mean_loss);
  const best = sorted[0];
  const worst = sorted[sorted.length - 1];
  const ratio = worst.mean_loss / (best.mean_loss || 1);
  const n = sorted[0].cumulative_losses.length;

  return (
    `Sur ${n} rounds de simulation : ` +
    `la stratégie ${best.name} minimise la perte espérée avec ${best.mean_loss.toFixed(2)} par round. ` +
    `La stratégie ${worst.name} est ${ratio.toFixed(1)}x plus coûteuse que ${best.name}. ` +
    `Ces résultats confirment empiriquement la supériorité de l'approche théorie des jeux.`
  );
}

export default function PerformanceTab({ network }: Props) {
  const [nRounds, setNRounds] = useState("1000");
  const [seed, setSeed] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<ComparisonResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const chartRef = useRef<HTMLDivElement>(null);

  const handleCompare = async () => {
    setLoading(true);
    setError(null);

    try {
      const res = await compareStrategies({
        nodes: network.nodes,
        edges: network.edges,
        budget_attacker: network.config.budget_attacker,
        budget_defender: network.config.budget_defender,
        n_rounds: Number(nRounds) || 1000,
        seed: seed ? Number(seed) : null,
        attack_type: "malware",
        defense_type: "firewall",
      });

      setResult(res);
    } catch (err) {
      console.error(err);
      setError("Erreur lors de la comparaison.");
    } finally {
      setLoading(false);
    }
  };

  const chartData = result
    ? (() => {
        const totalRounds = result.strategies[0]?.cumulative_losses.length ?? 0;
        const step = Math.max(1, Math.floor(totalRounds / 500));
        const data: Record<string, number>[] = [];

        for (let i = 0; i < totalRounds; i += step) {
          const point: Record<string, number> = { round: i + 1 };
          for (const s of result.strategies) {
            point[s.name] = Number(s.cumulative_losses[i].toFixed(2));
          }
          data.push(point);
        }

        if (totalRounds > 0) {
          const last = totalRounds - 1;
          const point: Record<string, number> = { round: last + 1 };
          for (const s of result.strategies) {
            point[s.name] = Number(s.cumulative_losses[last].toFixed(2));
          }
          data.push(point);
        }

        return data;
      })()
    : [];

  const sorted = result
    ? [...result.strategies].sort((a, b) => a.mean_loss - b.mean_loss)
    : [];

  const exportCSV = () => {
    if (!sorted.length) return;

    const header = "Stratégie,Perte moyenne,Écart-type,Gain vs Nash (%)";
    const rows = sorted.map(
      (s) => `${s.name},${s.mean_loss},${s.std},${s.gain_vs_nash_percent}`
    );

    const csv = [header, ...rows].join("\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);

    const a = document.createElement("a");
    a.href = url;
    a.download = "comparaison_strategies.csv";
    a.click();

    URL.revokeObjectURL(url);
  };

  const exportChart = () => {
    if (!chartRef.current) return;

    const svg = chartRef.current.querySelector("svg");
    if (!svg) return;

    const svgData = new XMLSerializer().serializeToString(svg);
    const blob = new Blob([svgData], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);

    const a = document.createElement("a");
    a.href = url;
    a.download = "pertes_cumulees.svg";
    a.click();

    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base">
            Analyse comparative des stratégies
          </CardTitle>
        </CardHeader>

        <CardContent className="space-y-4">
          <div className="flex gap-3">
            <div className="flex-1 space-y-1">
              <Label>Rounds</Label>
              <Input
                type="number"
                value={nRounds}
                onChange={(e) => setNRounds(e.target.value)}
              />
            </div>

            <div className="flex-1 space-y-1">
              <Label>Seed (opt.)</Label>
              <Input
                type="number"
                placeholder="42"
                value={seed}
                onChange={(e) => setSeed(e.target.value)}
              />
            </div>
          </div>

          <Button className="w-full" onClick={handleCompare} disabled={loading}>
            {loading ? (
              <>
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                Simulation en cours...
              </>
            ) : (
              "Lancer la comparaison complète"
            )}
          </Button>

          {error && <p className="text-sm text-red-500">{error}</p>}
        </CardContent>
      </Card>

      {result && (
        <>
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-base">Résultats comparés</CardTitle>
            </CardHeader>

            <CardContent>
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b text-left text-muted-foreground">
                      <th className="pb-2 pr-4">#</th>
                      <th className="pb-2 pr-4">Stratégie</th>
                      <th className="pb-2 pr-4 text-right">Perte moy.</th>
                      <th className="pb-2 pr-4 text-right">Écart-type</th>
                      <th className="pb-2 text-right">vs Nash</th>
                    </tr>
                  </thead>

                  <tbody>
                    {sorted.map((s, idx) => {
                      const bg =
                        idx === 0
                          ? "bg-green-50"
                          : idx === sorted.length - 1
                          ? "bg-red-50"
                          : idx === 1
                          ? "bg-yellow-50"
                          : "bg-orange-50";

                      return (
                        <tr key={s.name} className={`border-b ${bg}`}>
                          <td className="py-2 pr-4 font-medium">{idx + 1}</td>
                          <td className="py-2 pr-4">
                            {STRAT_ICONS[s.name] ?? ""} {s.name}
                          </td>
                          <td className="py-2 pr-4 text-right font-mono">
                            {s.mean_loss.toFixed(4)}
                          </td>
                          <td className="py-2 pr-4 text-right font-mono">
                            {s.std.toFixed(4)}
                          </td>
                          <td className="py-2 text-right font-mono">
                            {s.gain_vs_nash_percent === 0
                              ? "—"
                              : `+${s.gain_vs_nash_percent.toFixed(1)}%`}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-base">
                Perte cumulée du défenseur sur{" "}
                {result.strategies[0]?.cumulative_losses.length} rounds
              </CardTitle>
            </CardHeader>

            <CardContent>
              <div ref={chartRef}>
                <ResponsiveContainer width="100%" height={400}>
                  <LineChart data={chartData}>
                    <CartesianGrid strokeDasharray="3 3" opacity={0.3} />
                    <XAxis dataKey="round" fontSize={11} />
                    <YAxis fontSize={11} />
                    <Tooltip />
                    <Legend />

                    {result.strategies.map((s) => (
                      <Line
                        key={s.name}
                        type="monotone"
                        dataKey={s.name}
                        stroke={STRAT_COLORS[s.name] ?? "#888"}
                        dot={false}
                        strokeWidth={s.name.includes("Nash") ? 3 : 1.5}
                      />
                    ))}
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardContent className="py-4">
              <p className="text-sm">
                <span className="font-medium">Conclusion :</span>{" "}
                {generateConclusion(result)}
              </p>
            </CardContent>
          </Card>

          <div className="flex gap-3">
            <Button variant="secondary" size="sm" onClick={exportCSV}>
              Exporter CSV
            </Button>

            <Button variant="secondary" size="sm" onClick={exportChart}>
              Exporter graphique
            </Button>
          </div>
        </>
      )}
    </div>
  );
}