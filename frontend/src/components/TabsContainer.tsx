import { useState } from "react";
import type { NetworkResponse, NashResult } from "@/api";
import NetworkTab from "@/components/tabs/NetworkTab";
import PayoffMatrixTab from "@/components/tabs/PayoffMatrixTab";
import MixedStrategyTab from "@/components/tabs/MixedStrategyTab";
import SimulationTab from "@/components/tabs/SimulationTab";
import PerformanceTab from "@/components/tabs/PerformanceTab";

interface Props {
  network: NetworkResponse | null;
  nashResult: NashResult | null;
}

const TABS = [
  { id: "network", label: "Réseau", needsNash: false },
  { id: "matrix", label: "Matrice", needsNash: true },
  { id: "strategy", label: "Stratégies", needsNash: true },
  { id: "simulation", label: "Simulation", needsNash: true },
  { id: "performance", label: "Performance", needsNash: true },
] as const;

type TabId = (typeof TABS)[number]["id"];

export default function TabsContainer({ network, nashResult }: Props) {
  const [activeTab, setActiveTab] = useState<TabId>("network");

  return (
    <div className="space-y-4">
      {/* Tab bar */}
      <div className="flex gap-1 rounded-lg bg-gray-100 p-1">
        {TABS.map((tab) => {
          const disabled = tab.needsNash && !nashResult;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              disabled={disabled}
              onClick={() => setActiveTab(tab.id)}
              className={`flex-1 rounded-md px-3 py-1.5 text-sm font-medium transition-colors ${
                active
                  ? "bg-white shadow-sm text-foreground"
                  : disabled
                    ? "text-muted-foreground/40 cursor-not-allowed"
                    : "text-muted-foreground hover:text-foreground hover:bg-white/50"
              }`}
            >
              {tab.label}
            </button>
          );
        })}
      </div>

      {/* Tab content */}
      <div>
        {activeTab === "network" && <NetworkTab data={network} />}
        {activeTab === "matrix" && nashResult && (
          <PayoffMatrixTab result={nashResult} />
        )}
        {activeTab === "strategy" && nashResult && (
          <MixedStrategyTab result={nashResult} />
        )}
        {activeTab === "simulation" && network && (
          <SimulationTab network={network} />
        )}
        {activeTab === "performance" && network && (
          <PerformanceTab network={network} />
        )}
      </div>
    </div>
  );
}
