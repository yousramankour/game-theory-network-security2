import _createPlotlyComponent from "react-plotly.js/factory";
import Plotly from "plotly.js-dist-min";
import { Card, CardContent } from "@/components/ui/card";
import type { NashResult } from "@/api";

// CJS interop: the factory may land on .default or directly
const createPlotlyComponent =
  typeof _createPlotlyComponent === "function"
    ? _createPlotlyComponent
    : (_createPlotlyComponent as unknown as { default: typeof _createPlotlyComponent }).default;
const Plot = createPlotlyComponent(Plotly);

interface Props {
  result: NashResult;
}

export default function PayoffMatrixTab({ result }: Props) {
  const { payoff_matrix, action_labels_attacker, action_labels_defender } =
    result;

  const textMatrix = payoff_matrix.map((row) =>
    row.map((v) => v.toFixed(2))
  );

  const hoverMatrix = payoff_matrix.map((row, i) =>
    row.map(
      (v, j) =>
        `${action_labels_attacker[i]} vs ${action_labels_defender[j]}<br>U_A = ${v.toFixed(2)}`
    )
  );

  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-lg font-semibold">Matrice des gains U_A</h2>
        <p className="text-sm text-muted-foreground">
          Chaque case (i, j) représente le gain de l'attaquant s'il attaque le
          noeud i pendant que le défenseur protège le noeud j
        </p>
      </div>

      <div className="rounded-lg border bg-white p-2 overflow-x-auto">
        <Plot
          data={[
            {
              z: payoff_matrix,
              x: action_labels_defender,
              y: action_labels_attacker,
              type: "heatmap",
              colorscale: [
                [0, "#22c55e"],
                [0.5, "#fbbf24"],
                [1, "#ef4444"],
              ],
              text: textMatrix,
              texttemplate: "%{text}",
              hovertext: hoverMatrix,
              hoverinfo: "text",
              showscale: true,
              colorbar: { title: "Gain", titleside: "right" },
            } as Plotly.Data,
          ]}
          layout={{
            xaxis: {
              title: "Stratégie défenseur",
              tickangle: -45,
            },
            yaxis: {
              title: "Stratégie attaquant",
              autorange: "reversed",
            },
            margin: { l: 120, r: 60, t: 30, b: 100 },
            height: 500,
            font: { size: 11 },
          }}
          config={{ responsive: true, displayModeBar: false }}
          style={{ width: "100%" }}
        />
      </div>

      <Card>
        <CardContent className="py-3">
          {result.has_pure_equilibrium ? (
            <div className="text-sm">
              <span className="font-medium text-green-700">
                Équilibre en stratégies pures :
              </span>{" "}
              {result.pure_equilibria.map(([i, j], idx) => (
                <span key={idx} className="mr-2">
                  ({result.action_labels_attacker[i]},{" "}
                  {result.action_labels_defender[j]})
                </span>
              ))}
            </div>
          ) : (
            <p className="text-sm text-amber-700">
              Aucun équilibre pur — on cherche une stratégie mixte (voir
              onglet suivant)
            </p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
