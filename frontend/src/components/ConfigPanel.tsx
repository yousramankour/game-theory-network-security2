import { useState } from "react";
import { Loader2 } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Slider } from "@/components/ui/slider";
import { Label } from "@/components/ui/label";
import { Input } from "@/components/ui/input";
import { Separator } from "@/components/ui/separator";
import {
  generateNetwork,
  solveNash,
  type NetworkResponse,
  type NashResult,
  type AttackType,
  type DefenseType,
} from "@/api";

interface Props {
  network: NetworkResponse | null;
  onGenerate: (response: NetworkResponse) => void;
  onSolve: (result: NashResult) => void;
}

export default function ConfigPanel({ network, onGenerate, onSolve }: Props) {
  const [nNodes, setNNodes] = useState(15);
  const [budgetAttacker, setBudgetAttacker] = useState(50);
  const [budgetDefender, setBudgetDefender] = useState(50);
  const [seed, setSeed] = useState("");

  const [attackType, setAttackType] = useState<AttackType>("malware");
  const [defenseType, setDefenseType] = useState<DefenseType>("firewall");

  const [loadingGen, setLoadingGen] = useState(false);
  const [loadingSolve, setLoadingSolve] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [info, setInfo] = useState<{
    nodes: number;
    edges: number;
    dmz: number;
    core: number;
    user: number;
  } | null>(null);

  const handleGenerate = async () => {
    setLoadingGen(true);
    setError(null);

    try {
      const response = await generateNetwork({
        n_nodes: nNodes,
        budget_attacker: budgetAttacker,
        budget_defender: budgetDefender,
        seed: seed ? Number(seed) : null,
      });

      setInfo({
        nodes: response.nodes.length,
        edges: response.edges.length,
        dmz: response.nodes.filter((n) => n.layer === "DMZ").length,
        core: response.nodes.filter((n) => n.layer === "core").length,
        user: response.nodes.filter((n) => n.layer === "user").length,
      });

      onGenerate(response);
    } catch {
      setError(
        "Erreur lors de la génération du réseau. Vérifiez que le backend est lancé."
      );
    } finally {
      setLoadingGen(false);
    }
  };

  const handleSolve = async () => {
    if (!network) return;

    setLoadingSolve(true);
    setError(null);

    try {
      const result = await solveNash({
        nodes: network.nodes,
        edges: network.edges,
        budget_attacker: network.config.budget_attacker,
        budget_defender: network.config.budget_defender,
        attack_type: attackType,
        defense_type: defenseType,
      });

      onSolve(result);
    } catch {
      setError("Erreur lors de la résolution Nash. Vérifiez le backend.");
    } finally {
      setLoadingSolve(false);
    }
  };

  const sliderChange = (setter: (v: number) => void) => (v: number | number[]) =>
    setter(typeof v === "number" ? v : v[0]);

  return (
    <Card className="h-fit">
      <CardHeader>
        <CardTitle className="text-lg">Configuration</CardTitle>
      </CardHeader>

      <CardContent className="space-y-5">
        <div className="space-y-2">
          <Label>Nombre de noeuds : {nNodes}</Label>
          <Slider
            min={10}
            max={30}
            step={1}
            value={[nNodes]}
            onValueChange={sliderChange(setNNodes)}
          />
        </div>

        <div className="space-y-2">
          <Label>Budget attaquant : {budgetAttacker}</Label>
          <Slider
            min={1}
            max={100}
            step={1}
            value={[budgetAttacker]}
            onValueChange={sliderChange(setBudgetAttacker)}
          />
        </div>

        <div className="space-y-2">
          <Label>Budget défenseur : {budgetDefender}</Label>
          <Slider
            min={1}
            max={100}
            step={1}
            value={[budgetDefender]}
            onValueChange={sliderChange(setBudgetDefender)}
          />
        </div>

        <div className="space-y-2">
          <Label>Seed (optionnel)</Label>
          <Input
            type="number"
            placeholder="42"
            value={seed}
            onChange={(e) => setSeed(e.target.value)}
          />
        </div>

        <div className="space-y-2">
          <Label>Type d'attaque</Label>
          <select
            value={attackType}
            onChange={(e) => setAttackType(e.target.value as AttackType)}
            className="w-full rounded-md border p-2"
          >
            <option value="DDoS">DDoS</option>
            <option value="malware">Malware</option>
            <option value="phishing">Phishing</option>
          </select>
        </div>

        <div className="space-y-2">
          <Label>Type de défense</Label>
          <select
            value={defenseType}
            onChange={(e) => setDefenseType(e.target.value as DefenseType)}
            className="w-full rounded-md border p-2"
          >
            <option value="firewall">Firewall</option>
            <option value="IDS">IDS</option>
          </select>
        </div>

        <Button className="w-full" onClick={handleGenerate} disabled={loadingGen}>
          {loadingGen && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
          Générer le réseau
        </Button>

        {info && (
          <>
            <Separator />
            <div className="space-y-1 text-sm">
              <p className="font-semibold">Infos réseau</p>
              <p>Noeuds : {info.nodes}</p>
              <p>Arêtes : {info.edges}</p>
              <p>
                DMZ : {info.dmz} &middot; Coeur : {info.core} &middot; Users :{" "}
                {info.user}
              </p>
            </div>
          </>
        )}

        <Separator />

        <Button
          className="w-full"
          variant="secondary"
          onClick={handleSolve}
          disabled={!network || loadingSolve}
        >
          {loadingSolve && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
          Résoudre (Nash)
        </Button>

        {error && <p className="text-sm text-red-500">{error}</p>}
      </CardContent>
    </Card>
  );
}