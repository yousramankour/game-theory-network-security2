import { useState } from "react";
import ConfigPanel from "@/components/ConfigPanel";
import TabsContainer from "@/components/TabsContainer";
import type { NetworkResponse, NashResult } from "@/api";

export default function App() {
  const [network, setNetwork] = useState<NetworkResponse | null>(null);
  const [nashResult, setNashResult] = useState<NashResult | null>(null);

  const handleGenerate = (response: NetworkResponse) => {
    setNetwork(response);
    setNashResult(null); // reset Nash quand on re-génère
  };

  return (
    <div className="min-h-screen bg-gray-50">
      {/* Header */}
      <header className="sticky top-0 z-10 border-b bg-white/80 backdrop-blur">
        <div className="mx-auto flex h-14 max-w-7xl items-center px-6">
          <h1 className="text-lg font-bold tracking-tight">
            Game Theory Network Security
          </h1>
        </div>
      </header>

      {/* Contenu principal */}
      <main className="mx-auto flex max-w-7xl gap-6 p-6">
        <aside className="w-80 shrink-0">
          <ConfigPanel
            network={network}
            onGenerate={handleGenerate}
            onSolve={setNashResult}
          />
        </aside>
        <section className="flex-1">
          <TabsContainer network={network} nashResult={nashResult} />
        </section>
      </main>
    </div>
  );
}
