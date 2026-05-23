import CytoscapeComponent from "react-cytoscapejs";
import type { Stylesheet, ElementDefinition } from "cytoscape";
import type { NetworkResponse } from "@/api";

const LAYER_COLORS: Record<string, string> = {
  DMZ: "#f97316",
  core: "#f6ea3b",
  user: "#3b82f6",
};

const LAYER_ICONS: Record<string, string> = {
  DMZ: "🌐",
  core: "🗄️",
  user: "💻",
};

const LAYER_LABELS = [
  { key: "DMZ", label: "🌐 DMZ", color: "#f97316" },
  { key: "core", label: "🗄️ Core", color: "#f6ea3b" },
  { key: "user", label: "💻 User", color: "#3b82f6" },
];

interface Props {
  data: NetworkResponse | null;
  attackedNode?: string | number | null;
  defendedNode?: string | number | null;
  attackSuccess?: boolean | null;
}

function buildElements(
  data: NetworkResponse,
  attackedNode?: string | number | null,
  defendedNode?: string | number | null,
  attackSuccess?: boolean | null
): ElementDefinition[] {
  const nodes: ElementDefinition[] = data.nodes.map((n) => {
    const nodeId = String(n.id);

    let classes = "";

    if (
      attackedNode !== null &&
      String(attackedNode) === nodeId
    ) {
      classes += " attacked";
    }

    if (
      defendedNode !== null &&
      String(defendedNode) === nodeId
    ) {
      classes += " defended";
    }

    if (
      attackedNode !== null &&
      String(attackedNode) === nodeId &&
      attackSuccess
    ) {
      classes += " success";
    }

    return {
      data: {
        id: nodeId,
        label: `${LAYER_ICONS[n.layer] ?? ""} N${n.id}`,
        layer: n.layer,
        value: n.value,
      },

      classes,

      position: {
        x: n.x * 800,
        y: (1 - n.y) * 600,
      },
    };
  });

  const edges: ElementDefinition[] = data.edges.map((e) => ({
    data: {
      source: String(e.source),
      target: String(e.target),
    },
  }));

  return [...nodes, ...edges];
}

const stylesheet: Stylesheet[] = [
  {
    selector: "node",
    style: {
      label: "data(label)",
      "text-valign": "center",
      "text-halign": "center",
      color: "#fff",
      "font-weight": "bold",
      "font-size": "11px",

      "border-width": 2,
      "border-color": "#fff",

      "background-color": (
        ele: cytoscape.NodeSingular
      ) =>
        LAYER_COLORS[
          ele.data("layer")
        ] ?? "#888",

      width: (
        ele: cytoscape.NodeSingular
      ) =>
        20 +
        (ele.data("value") as number) * 4,

      height: (
        ele: cytoscape.NodeSingular
      ) =>
        20 +
        (ele.data("value") as number) * 4,
    } as unknown as cytoscape.Css.Node,
  },

  {
    selector: ".attacked",
    style: {
      "background-color": "#ef4444",
      "border-color": "#7f1d1d",
      "border-width": 6,

      "shadow-blur": 30,
      "shadow-color": "#ef4444",
      "shadow-opacity": 1,
    } as unknown as cytoscape.Css.Node,
  },

  {
    selector: ".defended",
    style: {
      "background-color": "#22c55e",
      "border-color": "#166534",
      "border-width": 6,

      "shadow-blur": 30,
      "shadow-color": "#22c55e",
      "shadow-opacity": 1,
    } as unknown as cytoscape.Css.Node,
  },

  {
    selector: ".success",
    style: {
      "background-color": "#dc2626",

      "shadow-blur": 40,
      "shadow-color": "#dc2626",
      "shadow-opacity": 1,
    } as unknown as cytoscape.Css.Node,
  },

  {
    selector: "edge",
    style: {
      "line-color": "#94a3b8",
      width: 2,
      opacity: 0.6,
      "curve-style": "bezier",
    },
  },
];

export default function NetworkGraph({
  data,
  attackedNode = null,
  defendedNode = null,
  attackSuccess = null,
}: Props) {
  if (!data) {
    return (
      <div className="flex h-[600px] items-center justify-center rounded-lg border bg-gray-50 text-muted-foreground">
        <p className="text-center text-sm">
          Aucun réseau généré
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-2">
      <div className="rounded-lg border bg-gray-50 overflow-hidden">
        <CytoscapeComponent
          key={`${attackedNode}-${defendedNode}-${attackSuccess}`}
          elements={buildElements(
            data,
            attackedNode,
            defendedNode,
            attackSuccess
          )}
          stylesheet={stylesheet}
          layout={{ name: "preset" }}
          style={{
            width: "100%",
            height: "600px",
          }}
          userZoomingEnabled
          userPanningEnabled
        />
      </div>

      <div className="flex items-center justify-center gap-4">
        {LAYER_LABELS.map((l) => (
          <div
            key={l.key}
            className="flex items-center gap-1.5 text-sm"
          >
            <span
              className="inline-block h-3 w-3 rounded-sm"
              style={{
                backgroundColor: l.color,
              }}
            />

            {l.label}
          </div>
        ))}
      </div>
    </div>
  );
}