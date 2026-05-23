import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import type { NashResult } from "@/api";

interface Props {
  result: NashResult;
}

function shannon(probs: number[]): number {
  return -probs.reduce((s, p) => (p > 0 ? s + p * Math.log2(p) : s), 0);
}

function StrategyBars({
  label,
  icon,
  strategy,
  labels,
  support,
  color,
}: {
  label: string;
  icon: string;
  strategy: number[];
  labels: string[];
  support: number[];
  color: string;
}) {
  const entropy = shannon(strategy);

  return (
    <Card>
      <CardHeader className="pb-3">
        <CardTitle className="text-base">
          {icon} {label}
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-2">
        {strategy.map((p, i) => {
          const active = support.includes(i);
          return (
            <div
              key={i}
              className={`flex items-center gap-2 text-sm ${
                active ? "" : "opacity-40"
              }`}
            >
              <span className="w-24 shrink-0 truncate text-xs">
                {labels[i]}
              </span>
              <div className="relative h-4 flex-1 rounded-full bg-gray-100 overflow-hidden">
                <div
                  className="absolute inset-y-0 left-0 rounded-full transition-all"
                  style={{
                    width: `${(p * 100).toFixed(1)}%`,
                    backgroundColor: color,
                  }}
                />
              </div>
              <span className="w-14 text-right text-xs font-mono">
                {(p * 100).toFixed(1)}%
              </span>
            </div>
          );
        })}

        <div className="pt-2 text-xs text-muted-foreground space-y-0.5">
          <p>Entropie de Shannon : {entropy.toFixed(2)} bits</p>
          <p>Support : {support.length} stratégies actives</p>
        </div>
      </CardContent>
    </Card>
  );
}

function generateInterpretation(result: NashResult): string {
  const { attacker_strategy, defender_strategy, action_labels_defender, game_value } = result;

  // Trouver la stratégie dominante du défenseur
  const maxDefIdx = defender_strategy.indexOf(
    Math.max(...defender_strategy)
  );
  const maxDefPct = (defender_strategy[maxDefIdx] * 100).toFixed(0);
  const maxDefLabel = action_labels_defender[maxDefIdx];

  // Trouver la stratégie dominante de l'attaquant
  const maxAttIdx = attacker_strategy.indexOf(
    Math.max(...attacker_strategy)
  );
  const maxAttPct = (attacker_strategy[maxAttIdx] * 100).toFixed(0);
  const maxAttLabel = result.action_labels_attacker[maxAttIdx];

  const nAtt = result.support_attacker.length;
  const nDef = result.support_defender.length;

  return (
    `Le défenseur concentre ${maxDefPct}% de ses efforts sur "${maxDefLabel}". ` +
    `L'attaquant privilégie "${maxAttLabel}" à ${maxAttPct}%. ` +
    `L'attaquant diversifie sur ${nAtt} cibles tandis que le défenseur couvre ${nDef} nœuds. ` +
    `La valeur du jeu à l'équilibre est ${game_value.toFixed(2)}, ce qui représente ` +
    `le gain espéré de l'attaquant quand les deux joueurs jouent optimalement.`
  );
}

export default function MixedStrategyTab({ result }: Props) {
  return (
    <div className="space-y-6">
      {/* SECTION 1 — Invariance au support */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base">
            Calcul par invariance au support
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          <p>
            <span className="font-medium">Support attaquant :</span>{" "}
            {"{"}
            {result.support_attacker.map((i) => `a${i}`).join(", ")}
            {"}"}
          </p>
          <p>
            <span className="font-medium">Support défenseur :</span>{" "}
            {"{"}
            {result.support_defender.map((j) => `d${j}`).join(", ")}
            {"}"}
          </p>

          <div className="rounded-md bg-gray-100 p-3 font-mono text-xs leading-relaxed">
            {result.indifference_equations.map((eq, i) => (
              <div key={i}>{eq}</div>
            ))}
          </div>

          <p className="font-medium text-green-700">
            Valeur du jeu : V = {result.game_value.toFixed(4)}
          </p>
        </CardContent>
      </Card>

      {/* SECTION 2 — Barres de stratégies */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <StrategyBars
          label="Attaquant"
          icon="⚔️"
          strategy={result.attacker_strategy}
          labels={result.action_labels_attacker}
          support={result.support_attacker}
          color="#ef4444"
        />
        <StrategyBars
          label="Défenseur"
          icon="🛡️"
          strategy={result.defender_strategy}
          labels={result.action_labels_defender}
          support={result.support_defender}
          color="#3b82f6"
        />
      </div>

      {/* SECTION 3 — Interprétation */}
      <Card>
        <CardContent className="py-4">
          <p className="text-sm">
            <span className="font-medium">Interprétation :</span>{" "}
            {generateInterpretation(result)}
          </p>
        </CardContent>
      </Card>
    </div>
  );
}
