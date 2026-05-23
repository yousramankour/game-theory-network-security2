from __future__ import annotations

import math
from typing import Literal, Optional

import cvxpy as cp
import numpy as np
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

# ──────────────────────────── App ────────────────────────────

app = FastAPI(title="Game Theory Network Security")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ╔══════════════════════════════════════════════════════════════╗
# ║  [P1]  CONSTANTES CYBERSÉCURITÉ                             ║
# ╚══════════════════════════════════════════════════════════════╝

# ── Types d'attaque disponibles ──────────────────────────────
# Chaque type d'attaque est caractérisé par un dictionnaire de
# multiplicateurs de valeur par layer.
#
# Interprétation : si l'attaquant utilise DDoS sur un nœud DMZ
# de valeur 5.0, la valeur effective perçue dans la matrice sera
# 5.0 * ATTACK_MULTIPLIERS["DDoS"]["DMZ"] = 5.0 * 1.4 = 7.0
#
# Pourquoi des multiplicateurs différents par layer ?
#   - DDoS : très efficace sur la DMZ (serveurs exposés) mais
#     peu sur les postes utilisateurs (pas de service public).
#   - Malware : plus dévastateur sur le core (données sensibles)
#     et sur les postes utilisateurs (propagation latérale).
#   - Phishing : cible les utilisateurs avant tout.
#
ATTACK_MULTIPLIERS: dict[str, dict[str, float]] = {
    "DDoS": {
        "DMZ":  1.4,   # serveurs exposés → très sensibles aux DDoS
        "core": 0.8,   # réseau interne → moins accessible directement
        "user": 0.5,   # postes utilisateurs → pas de services publics
    },
    "malware": {
        "DMZ":  0.9,   # DMZ cloisonnée → propagation limitée
        "core": 1.5,   # données critiques → impact maximal
        "user": 1.2,   # propagation latérale facile entre postes
    },
    "phishing": {
        "DMZ":  0.6,   # serveurs → pas d'humains à tromper
        "core": 1.0,   # admins core → cible intermédiaire
        "user": 1.6,   # utilisateurs finaux → cible principale
    },
}

# ── Types de défense disponibles ─────────────────────────────
# Chaque type de défense est caractérisé par un taux de réduction
# du gain de l'attaquant, par type d'attaque.
#
# Interprétation : si le défenseur utilise "firewall" face à un
# "DDoS", le gain de l'attaquant est multiplié par
# (1 - DEFENSE_REDUCTION["firewall"]["DDoS"]) = 1 - 0.55 = 0.45
#
# Pourquoi des taux différents ?
#   - Firewall : bloque très bien le DDoS (filtrage de flux),
#     moins efficace contre phishing (n'inspecte pas les e-mails).
#   - IDS (Intrusion Detection System) : détecte les signatures
#     de malware et phishing (analyse comportementale), moins
#     efficace contre le DDoS pur (volumétrique).
#
DEFENSE_REDUCTION: dict[str, dict[str, float]] = {
    "firewall": {
        "DDoS":     0.55,   # filtrage de flux → très efficace
        "malware":  0.30,   # détection signature de base → moyen
        "phishing": 0.10,   # ne filtre pas les contenus → faible
    },
    "IDS": {
        "DDoS":     0.15,   # détection volumétrique → faible
        "malware":  0.50,   # analyse comportementale → efficace
        "phishing": 0.45,   # analyse des liens/pièces jointes → bon
    },
}

# ── Paramètres de dominance faible ───────────────────────────
# Tolérance numérique pour la condition de dominance faible.
# Une stratégie A domine faiblement B si :
#   gain_A >= gain_B - DOMINANCE_TOL  pour toute réponse adverse
#
# On utilise une tolérance pour éviter qu'une différence de 1e-10
# (arrondi flottant) ne classe deux stratégies comme distinctes.
DOMINANCE_TOL: float = 1e-8

# ── Tolérance pour le test d'indifférence ────────────────────
# Seuil en dessous duquel on considère que deux espérances de gain
# sont "égales" du point de vue numérique (principe d'indifférence).
INDIFFERENCE_TOL: float = 1e-4

# ── Tolérance pour le gap minimax ────────────────────────────
# Le théorème minimax garantit  w* = v*  pour tout jeu fini à
# somme nulle.  En pratique, le solveur SCS introduit un petit
# écart numérique.  On signale une anomalie si gap > cette valeur.
MINIMAX_GAP_TOL: float = 1e-3

# ── Paramètre de spillover (effet de voisinage) ──────────────
# Contrôle l'intensité de la protection "croisée" du défenseur.
# Quand le défenseur protège le nœud j et que l'attaquant vise i,
# le défenseur réduit quand même le gain d'un facteur qui décroît
# exponentiellement avec la distance topologique dist(i,j).
#
#   p_succès(i,j) = budget_a / (budget_a + budget_d * exp(-SPILLOVER * dist(i,j)) + eps)
#
# SPILLOVER = 0   → aucun effet croisé (comportement original)
# SPILLOVER = 0.5 → atténuation douce sur les nœuds voisins
# SPILLOVER = 2.0 → protection très localisée (presque nulle à distance 2)
SPILLOVER: float = 0.5


# ──────────────────────── Modèles Pydantic ───────────────────

class NetworkConfig(BaseModel):
    """Paramètres de génération du réseau d'entreprise."""
    n_nodes: int = Field(ge=10, le=30)
    budget_attacker: float
    budget_defender: float
    seed: Optional[int] = None


class Node(BaseModel):
    """Représente un nœud du réseau (serveur, poste, équipement)."""
    id: int
    value: float          # valeur économique du nœud (coût de compromission)
    x: float              # position visuelle (pour le front)
    y: float
    layer: Literal["DMZ", "core", "user"]


class Edge(BaseModel):
    """Lien entre deux nœuds — représente une connexion réseau."""
    source: int
    target: int


class NetworkResponse(BaseModel):
    """Réponse de génération de réseau."""
    nodes: list[Node]
    edges: list[Edge]
    config: NetworkConfig


class PayoffMatrixRequest(BaseModel):
    """Requête pour construire et résoudre la matrice des gains.

    [P1] Ajout des champs attack_type, defense_type et edges.
    Les edges sont les arêtes réelles du graphe généré par /api/generate ;
    elles sont nécessaires pour calculer les vraies distances BFS dans
    la formule de spillover.
    """
    nodes: list[Node]
    edges: list[Edge]          # [P1-FIX] arêtes réelles du graphe
    budget_attacker: float
    budget_defender: float
    attack_type: Literal["DDoS", "malware", "phishing"] = "malware"
    defense_type: Literal["firewall", "IDS"] = "firewall"


class NashResult(BaseModel):
    """Résultat complet du solveur Nash — enrichi avec les champs P1."""

    # ── Matrice et labels ──────────────────────────────────────
    payoff_matrix: list[list[float]]
    action_labels_attacker: list[str]
    action_labels_defender: list[str]

    # ── Stratégies et valeur du jeu ───────────────────────────
    attacker_strategy: list[float]
    defender_strategy: list[float]
    game_value: float

    # ── Support et équations d'indifférence ───────────────────
    support_attacker: list[int]
    support_defender: list[int]
    indifference_equations: list[str]

    # ── Équilibres purs ───────────────────────────────────────
    has_pure_equilibrium: bool
    pure_equilibria: list[tuple[int, int]]

    # ── Élagage par dominance ─────────────────────────────────
    strategies_eliminees: dict[str, list[str]]
    """{'attacker': ['Attaque N2', ...], 'defender': ['Défend N5', ...]}"""

    # ── Robustesse numérique (principe d'indifférence) ────────
    is_robust: bool
    """True si toutes les espérances du support sont à < INDIFFERENCE_TOL de game_value."""
    indifference_check: dict[str, list[float]]
    """Espérance de gain de chaque action du support — pour débogage/affichage."""

    # ── Niveaux de sécurité ───────────────────────────────────
    valeur_securite_attaquant: float
    """w* : gain minimum garanti par la stratégie mixte de l'attaquant (Maximin)."""
    valeur_securite_defenseur: float
    """v* : perte maximale tolérée par la stratégie mixte du défenseur (Minimax)."""

    # ── [P1] Gap minimax ──────────────────────────────────────
    minimax_gap: float
    """
    [P1] |v* - w*| : écart entre les deux niveaux de sécurité.
    Le théorème minimax garantit que ce gap est nul pour tout jeu
    fini à somme nulle.  Un gap > MINIMAX_GAP_TOL signale un
    problème numérique dans le solveur.
    """

    # ── [P1] Meilleures réponses pures ────────────────────────
    best_response_attacker: int
    """
    [P1] Indice (dans l'espace original) de l'action pure qui
    maximise le gain espéré de l'attaquant face à la stratégie
    mixte du défenseur.
    Formule : argmax_i  Σ_j def_strat[j] * matrix[i,j]
    """
    best_response_defender: int
    """
    [P1] Indice (dans l'espace original) de l'action pure qui
    minimise la perte espérée du défenseur face à la stratégie
    mixte de l'attaquant.
    Formule : argmin_j  Σ_i att_strat[i] * matrix[i,j]
    """

    # ── [P1] Paramètres de scénario ───────────────────────────
    attack_type: str
    """Type d'attaque utilisé pour construire cette matrice."""
    defense_type: str
    """Type de défense utilisé pour construire cette matrice."""


class SimulationRequest(BaseModel):
    """Requête de simulation Monte Carlo."""
    nodes: list[Node]
    edges: list[Edge]          # [P1-FIX] arêtes réelles du graphe
    budget_attacker: float
    budget_defender: float
    strategy: Literal["nash", "random", "fixed", "proportional"]
    n_rounds: int = 1000
    seed: Optional[int] = None
    attack_type: Literal["DDoS", "malware", "phishing"] = "malware"
    defense_type: Literal["firewall", "IDS"] = "firewall"


class RoundResult(BaseModel):
    """Résultat d'un seul round de simulation."""
    t: int
    attacker_action: int
    defender_action: int
    payoff: float
    cumulative_payoff: float


class SimulationResponse(BaseModel):
    """Réponse complète d'une simulation Monte Carlo."""
    strategy_used: str
    rounds: list[RoundResult]
    empirical_mean: float
    theoretical_value: float
    std_deviation: float
    confidence_interval_95: tuple[float, float]
    payoff_distribution: dict[str, int]


class ComparisonRequest(BaseModel):
    """Requête de comparaison des 4 stratégies."""
    nodes: list[Node]
    edges: list[Edge]          # [P1-FIX] arêtes réelles du graphe
    budget_attacker: float
    budget_defender: float
    n_rounds: int = 1000
    seed: Optional[int] = None
    attack_type: Literal["DDoS", "malware", "phishing"] = "malware"
    defense_type: Literal["firewall", "IDS"] = "firewall"


class StrategyComparison(BaseModel):
    """Résultat d'une stratégie dans la comparaison des 4 modes."""
    name: str
    mean_loss: float
    std: float
    cumulative_losses: list[float]
    gain_vs_nash_percent: float


class ComparisonResponse(BaseModel):
    """Réponse de la comparaison des 4 stratégies."""
    strategies: list[StrategyComparison]


# ──────────────────── Logique de génération ───────────────────

def generate_network(config: NetworkConfig) -> NetworkResponse:
    """Génère un réseau d'entreprise à trois couches (DMZ, Core, Users).

    Architecture :
      - DMZ  (~20 % des nœuds) : serveurs exposés sur Internet.
                                  Valeurs modérées (4–6).
      - Core (~25 % des nœuds) : cœur de réseau, données critiques.
                                  Valeurs élevées (8–10).
      - User (reste)            : postes utilisateurs, valeurs faibles (1–3).

    Topologie :
      - Chaque nœud DMZ est connecté à 2 nœuds core (point d'entrée).
      - Chaque nœud user est connecté à 1–2 nœuds core.
      - Les nœuds DMZ peuvent être reliés entre eux (prob. 20 %).
    """
    rng = np.random.default_rng(config.seed)
    n = config.n_nodes

    # Répartition des nœuds par couche
    n_dmz   = max(2, round(n * 0.20))
    n_core  = max(2, round(n * 0.25))
    n_users = n - n_dmz - n_core

    nodes: list[Node] = []
    node_id = 0

    def _make_nodes(count, layer, val_lo, val_hi, y_pos):
        """Crée `count` nœuds d'un même layer, alignés horizontalement."""
        nonlocal node_id
        ids = []
        xs = np.linspace(0.1, 0.9, count) if count > 1 else np.array([0.5])
        for i in range(count):
            nodes.append(Node(
                id=node_id,
                value=round(float(rng.uniform(val_lo, val_hi)), 2),
                x=float(xs[i]),
                y=y_pos,
                layer=layer,
            ))
            ids.append(node_id)
            node_id += 1
        return ids

    dmz_ids  = _make_nodes(n_dmz,   "DMZ",  4, 6,  0.85)
    core_ids = _make_nodes(n_core,  "core", 8, 10, 0.50)
    user_ids = _make_nodes(n_users, "user", 1, 3,  0.15)

    # Construction des arêtes (ensemble pour éviter les doublons)
    edge_set: set[tuple[int, int]] = set()

    def _add_edge(a: int, b: int) -> None:
        if a != b:
            edge_set.add((min(a, b), max(a, b)))

    # DMZ → core (2 connexions par nœud DMZ)
    for d in dmz_ids:
        for t in rng.choice(core_ids, size=min(2, len(core_ids)), replace=False):
            _add_edge(d, int(t))

    # User → core (1 ou 2 connexions par poste)
    for u in user_ids:
        k = int(rng.integers(1, 3))
        for t in rng.choice(core_ids, size=min(k, len(core_ids)), replace=False):
            _add_edge(u, int(t))

    # DMZ ↔ DMZ (20 % de probabilité)
    for i in range(len(dmz_ids)):
        for j in range(i + 1, len(dmz_ids)):
            if rng.random() < 0.20:
                _add_edge(dmz_ids[i], dmz_ids[j])

    edges = [Edge(source=s, target=t) for s, t in sorted(edge_set)]
    return NetworkResponse(nodes=nodes, edges=edges, config=config)


# ╔══════════════════════════════════════════════════════════════╗
# ║  [P1]  DISTANCE TOPOLOGIQUE RÉELLE PAR BFS                 ║
# ╚══════════════════════════════════════════════════════════════╝

def compute_bfs_distances(nodes: list[Node], edges: list[Edge]) -> np.ndarray:
    """[P1 — CORRIGÉ] Calcule la vraie distance topologique entre tous les nœuds
    du réseau en utilisant les arêtes réelles générées par generate_network().

    POURQUOI L'ANCIENNE VERSION ÉTAIT FAUSSE :
    ──────────────────────────────────────────
    L'ancienne implémentation (compute_layer_distances) assignait une distance
    basée uniquement sur la couche (layer) du nœud :

        dist_old(i, j) = abs(layer_order[i] - layer_order[j])

    Conséquence : deux serveurs DMZ distincts (A et B) sans aucun lien entre
    eux avaient une distance de 0.  La formule de spillover devenait :

        spillover = exp(-SPILLOVER * 0) = 1.0

    ...ce qui signifiait que protéger A protégeait B à 100 %, exactement comme
    si l'on défendait directement B.  C'est théoriquement faux et trivialement
    réfutable à la soutenance.

    ALGORITHME UTILISÉ — BFS depuis chaque nœud source :
    ──────────────────────────────────────────────────────
    On construit d'abord la liste d'adjacence du graphe (non orienté), puis
    on lance un BFS depuis chaque nœud u.  Le BFS parcourt les nœuds en
    couches successives : tous les voisins directs (distance 1), puis leurs
    voisins (distance 2), etc.  C'est l'algorithme standard pour calculer
    les plus courts chemins dans un graphe non pondéré.

    Complexité : O(n * (n + m))  avec n nœuds et m arêtes.
    Pour n ≤ 30, c'est négligeable.

    CAS PARTICULIER — nœuds non connectés :
    Deux nœuds sans chemin entre eux (composantes connexes distinctes) reçoivent
    une distance de +∞ (représentée par n + 1, la distance maximale possible
    dans un graphe à n nœuds + 1 pour rester fini).
    Dans la formule de spillover, cela donne :
        exp(-SPILLOVER * (n+1))  ≈ 0
    ce qui est correct : la défense ne se propage pas entre composantes isolées.

    PARAMÈTRES :
        nodes : liste des nœuds (on utilise node.id comme identifiant)
        edges : liste des arêtes réelles (Edge.source, Edge.target)

    RETOURNE :
        dist_matrix (n×n, dtype=float) :
            dist_matrix[i, j] = longueur du plus court chemin entre le
            nœud d'index i et le nœud d'index j dans la liste `nodes`.
            (i et j sont les POSITIONS dans la liste, pas les node.id)
    """
    n = len(nodes)

    # ── Table de correspondance id → index dans la liste nodes ─
    # Les node.id peuvent être non contigus ou non triés ; on normalise.
    id_to_idx: dict[int, int] = {nd.id: idx for idx, nd in enumerate(nodes)}

    # ── Liste d'adjacence (graphe non orienté) ──────────────────
    # adj[idx] = ensemble des indices des voisins directs du nœud idx
    adj: list[list[int]] = [[] for _ in range(n)]
    for edge in edges:
        u = id_to_idx.get(edge.source)
        v = id_to_idx.get(edge.target)
        if u is not None and v is not None:
            adj[u].append(v)
            adj[v].append(u)   # le graphe est non orienté

    # ── Valeur sentinelle pour les nœuds non connectés ──────────
    # On choisit n + 1 (> diamètre max possible) plutôt que float('inf')
    # pour rester compatible avec les opérations numpy sans NaN.
    INF = n + 1

    # ── BFS depuis chaque nœud source ───────────────────────────
    dist_matrix = np.full((n, n), fill_value=float(INF), dtype=float)

    for src in range(n):
        # La distance d'un nœud à lui-même est toujours 0.
        # Note : dans build_payoff_matrix, le cas i == j est traité
        # séparément (défense directe), donc cette valeur ne sera
        # jamais utilisée dans le calcul du spillover.
        dist_matrix[src, src] = 0.0

        # File d'attente BFS : contient les nœuds à explorer
        # On utilise une simple liste comme file FIFO (collections.deque
        # serait O(1) en popleft, mais pour n ≤ 30 la différence est nulle).
        queue: list[int] = [src]
        visited: set[int] = {src}

        while queue:
            current = queue.pop(0)          # nœud en tête de file
            current_dist = dist_matrix[src, current]

            for neighbor in adj[current]:
                if neighbor not in visited:
                    visited.add(neighbor)
                    dist_matrix[src, neighbor] = current_dist + 1.0
                    queue.append(neighbor)

    return dist_matrix


# ╔══════════════════════════════════════════════════════════════╗
# ║  [P1]  MATRICE DES GAINS CORRIGÉE (TULLOCK + SPILLOVER)    ║
# ╚══════════════════════════════════════════════════════════════╝

def build_payoff_matrix(
    nodes: list[Node],
    budget_a: float,
    budget_d: float,
    attack_type: str = "malware",
    defense_type: str = "firewall",
    edges: list[Edge] | None = None,
) -> tuple[np.ndarray, list[str], list[str]]:
    """[P1] Construit la matrice de gains U_A[i,j] avec Tullock + spillover.

    MODÈLE ORIGINAL (avant P1) :
      - Si l'attaquant cible i et le défenseur protège j :
          * i == j  →  p = budget_a / (budget_a + budget_d)
          * i != j  →  p = budget_a / budget_a  ≈ 1  (défenseur inutile)
      Problème : quand i ≠ j, le défenseur n'a aucun impact, ce qui est
      irréaliste (un firewall protège aussi partiellement les nœuds voisins).

    MODÈLE CORRIGÉ (P1) :
    ─────────────────────
    Étape 1 — Valeur effective du nœud cible :
        v_eff(i) = valeur_brute(i)
                   × ATTACK_MULTIPLIERS[attack_type][layer(i)]
                   × (1 - DEFENSE_REDUCTION[defense_type][attack_type])

    Étape 2 — Probabilité de succès de l'attaque (fonction de Tullock) :
        Si i == j (défenseur sur le même nœud) :
            p(i,j) = budget_a / (budget_a + budget_d + ε)
            → Le défenseur est directement en face → efficacité maximale.

        Si i != j (défenseur sur un nœud différent) :
            dist(i,j)         = longueur du PLUS COURT CHEMIN dans le graphe
                                 réel (BFS sur les arêtes de Sprint 1)
            spillover(i,j)    = exp(-SPILLOVER × dist(i,j))
                                 décroît exponentiellement avec la vraie
                                 distance réseau entre j (défendu) et i (attaqué).

            p(i,j) = budget_a / (budget_a + budget_d × spillover(i,j) + ε)

    Étape 3 — Gain attendu :
        U_A[i,j] = v_eff(i) × p(i,j)

    PARAMÈTRES :
        nodes        : liste des nœuds du réseau
        budget_a     : budget total de l'attaquant
        budget_d     : budget total du défenseur
        attack_type  : "DDoS" | "malware" | "phishing"
        defense_type : "firewall" | "IDS"
        edges        : arêtes réelles du graphe (issues de generate_network).
                       Si None, on utilise un graphe vide → spillover nul
                       pour tous les nœuds non identiques (fallback sûr).
    """
    n   = len(nodes)
    eps = 0.01  # évite la division par zéro

    # ── Matrice de distances topologiques RÉELLES (BFS) ──────
    # dist_matrix[i,j] = longueur du plus court chemin entre le nœud
    # d'index i et celui d'index j dans le graphe réel du réseau.
    # On passe les arêtes réelles : deux nœuds DMZ sans lien auront
    # une distance ≥ 2 (en passant par le core), et non plus 0.
    dist_matrix = compute_bfs_distances(nodes, edges if edges is not None else [])

    # ── Pré-calcul des valeurs effectives ────────────────────
    # On applique le multiplicateur d'attaque et la réduction de défense
    # sur la valeur brute de chaque nœud.
    #
    # Note : la réduction de défense est ici appliquée globalement
    # (elle représente l'effet de la technologie de défense déployée,
    # indépendamment du nœud exact protégé).
    defense_factor = 1.0 - DEFENSE_REDUCTION[defense_type][attack_type]

    effective_values = np.array([
        nodes[i].value
        * ATTACK_MULTIPLIERS[attack_type][nodes[i].layer]
        * defense_factor
        for i in range(n)
    ])

    # ── Construction de la matrice ───────────────────────────
    matrix = np.zeros((n, n))

    for i in range(n):     # i = nœud attaqué
        for j in range(n): # j = nœud défendu

            if i == j:
                # ─ Cas 1 : attaque directe (nœud attaqué = nœud défendu)
                # Le défenseur est sur le même nœud → efficacité maximale.
                # Probabilité de succès standard de Tullock :
                #   p = budget_a / (budget_a + budget_d + ε)
                p = budget_a / (budget_a + budget_d + eps)

            else:
                # ─ Cas 2 : défense croisée (nœud défendu ≠ nœud attaqué)
                #
                # L'effet défensif se propage avec une atténuation
                # exponentielle selon la distance topologique.
                #   spillover = exp(-SPILLOVER * dist(i,j))
                #
                # Exemples :
                #   dist=0 → spillover=1.00 (même layer, max effet)
                #   dist=1 → spillover=exp(-0.5) ≈ 0.61
                #   dist=2 → spillover=exp(-1.0) ≈ 0.37
                #
                # Puis Tullock modifié :
                #   p = budget_a / (budget_a + budget_d * spillover + ε)
                spillover = math.exp(-SPILLOVER * dist_matrix[i, j])
                p = budget_a / (budget_a + budget_d * spillover + eps)

            # Gain espéré = valeur effective × probabilité de succès
            matrix[i][j] = round(effective_values[i] * p, 4)

    labels_a = [f"Attaque N{nd.id}" for nd in nodes]
    labels_d = [f"Défend N{nd.id}"  for nd in nodes]

    return matrix, labels_a, labels_d


# ╔══════════════════════════════════════════════════════════════╗
# ║  [P1]  ÉLIMINATION PAR DOMINANCE STRICTE + TOLÉRANCE NUM. ║
# ╚══════════════════════════════════════════════════════════════╝

def eliminate_dominated(
    matrix: np.ndarray,
    labels_a: list[str],
    labels_d: list[str],
) -> tuple[np.ndarray, list[str], list[str], dict[str, list[str]]]:
    """Élimination itérative des stratégies STRICTEMENT dominées avec tolérance numérique.

    POURQUOI PAS LA DOMINANCE FAIBLE (et pourquoi c'était une erreur) :
    ────────────────────────────────────────────────────────────────────
    La version précédente utilisait la dominance faible (>=).  C'est
    théoriquement dangereux pour deux raisons cumulées :

      1. DÉPENDANCE À L'ORDRE D'ÉLIMINATION
         L'élimination itérative de stratégies STRICTEMENT dominées
         est ordre-invariante : peu importe l'ordre dans lequel on
         élimine les lignes, on aboutit toujours au même ensemble
         réduit.  Ce théorème (Gilboa, Kalai, Zemel 1990) ne s'applique
         PAS à la dominance faible.  Avec la dominance faible, éliminer
         la ligne 2 avant la ligne 3 peut détruire un équilibre de Nash
         mixte qui utilisait la ligne 3.

      2. ÉLIMINATION ABUSIVE D'ÉQUILIBRES MIXTES
         Les équilibres de Nash mixtes reposent précisément sur
         l'indifférence entre des stratégies qui donnent le MÊME gain
         espéré.  Si A et B donnent le même gain sur toutes les colonnes,
         A "domine faiblement" B et vice-versa.  Éliminer B détruit
         l'équilibre qui mélangeait A et B.

    SOLUTION RETENUE — DOMINANCE STRICTE + TOLÉRANCE NUMÉRIQUE :
    ────────────────────────────────────────────────────────────
    On revient à la condition  gain_k > gain_i  (strictement), mais
    on y intègre une tolérance numérique DOMINANCE_TOL = 1e-6 pour
    absorber les micro-erreurs d'arrondi des flottants IEEE 754.

    La règle exacte est :
        k domine strictement i  ⟺
            gain_k[j] > gain_i[j] + DOMINANCE_TOL   pour TOUT j actif

    Autrement dit, on exige que k soit strictement supérieur à i
    par une marge minimale de 1e-6 sur CHAQUE colonne.  Des valeurs
    qui diffèrent de 1e-10 (arrondi pur) ne déclenchent pas d'élimination.

    PROPRIÉTÉS CONSERVÉES :
      ✓ Ordre-invariance : on peut toujours inverser l'ordre des éliminations
        et obtenir le même résultat final.
      ✓ Conservation des équilibres : aucun équilibre de Nash (pur ou mixte)
        de la matrice originale n'est détruit.
      ✓ Stabilité numérique : la tolérance absorbe les égalités flottantes
        sans basculer vers la dominance faible.

    RÈGLES COMPLÈTES :
      Attaquant (maximise, lignes) :
        k domine strictement i si :
          matrix[k,j] > matrix[i,j] + DOMINANCE_TOL   pour TOUT j actif

      Défenseur (minimise, colonnes) :
        l domine strictement j si :
          matrix[i,l] < matrix[i,j] - DOMINANCE_TOL   pour TOUT i actif
          (colonne l engendre des gains strictement inférieurs pour l'attaquant
           → meilleure pour le défenseur dans tous les cas)
    """
    eliminated_a: list[str] = []
    eliminated_d: list[str] = []

    # row_mask et col_mask conservent les indices originaux des lignes/colonnes
    # encore en jeu.  On travaille toujours sur la matrice originale complète
    # (via np.ix_) pour éviter les erreurs d'indexation lors de la réduction.
    row_mask = list(range(matrix.shape[0]))
    col_mask = list(range(matrix.shape[1]))

    changed = True
    while changed:
        # Itérer jusqu'à stabilité : aucune ligne ni colonne éliminée
        # lors d'un passage complet.  Convergence garantie car on ne fait
        # que retirer des éléments d'ensembles finis.
        changed = False

        # ── Élimination des lignes dominées (attaquant) ─────────
        new_row_mask = []
        for i in row_mask:
            dominated = False

            # Sous-matrice active : lignes et colonnes encore en jeu.
            # On la recalcule à chaque nœud i pour tenir compte des
            # lignes déjà éliminées dans ce même passage.
            sub   = matrix[np.ix_(row_mask, col_mask)]
            loc_i = row_mask.index(i)

            for k_local, k in enumerate(row_mask):
                if k == i:
                    continue

                # Dominance stricte de k sur i avec tolérance numérique :
                #   k domine i  ⟺  gain_k[j] > gain_i[j] + TOL  pour tout j
                #
                # diffs[j] = gain_k[j] - gain_i[j]
                # La condition devient : tous les diffs > DOMINANCE_TOL
                diffs = sub[k_local, :] - sub[loc_i, :]

                if np.all(diffs > DOMINANCE_TOL):
                    # k domine strictement i → i ne sera jamais jouée
                    # par un attaquant rationnel, quelle que soit la
                    # réponse du défenseur.
                    dominated = True
                    break

            if dominated:
                eliminated_a.append(labels_a[i])
                changed = True
            else:
                new_row_mask.append(i)

        row_mask = new_row_mask

        # ── Élimination des colonnes dominées (défenseur) ───────
        # Le défenseur MINIMISE le gain de l'attaquant.
        # La colonne l domine la colonne j (pour le défenseur) si
        # l'attaquant gagne strictement moins sur l que sur j,
        # quelle que soit la ligne (stratégie d'attaque).
        new_col_mask = []
        for j in col_mask:
            dominated = False

            sub   = matrix[np.ix_(row_mask, col_mask)]
            loc_j = col_mask.index(j)

            for l_local, l in enumerate(col_mask):
                if l == j:
                    continue

                # Dominance stricte de l sur j (côté défenseur) :
                #   l domine j  ⟺  matrix[i,l] < matrix[i,j] - TOL  pour tout i
                #
                # diffs[i] = matrix[i,j] - matrix[i,l]  > 0 ⟹ l est meilleure pour D
                diffs = sub[:, loc_j] - sub[:, l_local]

                if np.all(diffs > DOMINANCE_TOL):
                    dominated = True
                    break

            if dominated:
                eliminated_d.append(labels_d[j])
                changed = True
            else:
                new_col_mask.append(j)

        col_mask = new_col_mask

    # ── Matrice réduite finale ────────────────────────────────
    reduced_matrix   = matrix[np.ix_(row_mask, col_mask)]
    reduced_labels_a = [labels_a[i] for i in row_mask]
    reduced_labels_d = [labels_d[j] for j in col_mask]
    eliminated       = {"attacker": eliminated_a, "defender": eliminated_d}

    return reduced_matrix, reduced_labels_a, reduced_labels_d, eliminated


# ── Équilibres purs (inchangé) ────────────────────────────────

def find_pure_equilibria(matrix: np.ndarray) -> list[tuple[int, int]]:
    """Cherche les points-selles (équilibres de Nash en stratégies pures).

    Un point-selle (i, j) vérifie simultanément :
      - matrix[i,j] est le MAXIMUM de sa colonne j
          → l'attaquant ne peut pas faire mieux face à cette défense
      - matrix[i,j] est le MINIMUM de sa ligne i
          → le défenseur ne peut pas faire mieux face à cette attaque

    Si un tel point existe, les deux joueurs ont intérêt à y rester :
    c'est l'équilibre de Nash en stratégies pures.
    """
    equilibria = []
    for i in range(matrix.shape[0]):
        for j in range(matrix.shape[1]):
            val = matrix[i, j]
            if val >= matrix[:, j].max() and val <= matrix[i, :].min():
                equilibria.append((i, j))
    return equilibria


def build_pure_nash_result(
    original_matrix: np.ndarray,
    reduced_matrix: np.ndarray,
    row_mask: list[int],
    col_mask: list[int],
    pure_eq: list[tuple[int, int]],
    labels_a_orig: list[str],
    labels_d_orig: list[str],
    labels_a_red: list[str],
    labels_d_red: list[str],
    eliminated: dict[str, list[str]],
    game_value: float,
    attack_type: str,
    defense_type: str,
) -> NashResult:
    """Construit NashResult quand un équilibre pur existe (early exit LP).

    En stratégie pure, les meilleures réponses coïncident avec l'équilibre.
    Le gap minimax est 0 par définition (v* = w* = valeur du point-selle).
    """
    n_orig = len(labels_a_orig)

    # ── Stratégies pures : prob 1.0 sur l'action d'équilibre ─
    # On prend le premier équilibre trouvé (s'il y en a plusieurs,
    # ils ont tous la même valeur dans un jeu à somme nulle).
    eq_i_red, eq_j_red = pure_eq[0]
    eq_i_orig = row_mask[eq_i_red]  # ré-indexation dans l'espace original
    eq_j_orig = col_mask[eq_j_red]

    att_strategy = [0.0] * n_orig
    def_strategy = [0.0] * n_orig
    att_strategy[eq_i_orig] = 1.0
    def_strategy[eq_j_orig] = 1.0

    # Ré-indexation des équilibres dans l'espace original
    pure_eq_orig = [(row_mask[i], col_mask[j]) for (i, j) in pure_eq]

    # Équation triviale (stratégie pure → pas besoin d'équation d'indifférence)
    eq_label = (
        f"U_A({labels_a_orig[eq_i_orig]}, {labels_d_orig[eq_j_orig]}) "
        f"= {round(game_value, 4)} [équilibre pur — stratégies mixtes inutiles]"
    )

    # [P1] En stratégie pure, la meilleure réponse est l'action d'équilibre elle-même
    return NashResult(
        payoff_matrix=original_matrix.round(4).tolist(),
        action_labels_attacker=labels_a_orig,
        action_labels_defender=labels_d_orig,
        attacker_strategy=[round(p, 6) for p in att_strategy],
        defender_strategy=[round(p, 6) for p in def_strategy],
        game_value=round(game_value, 4),
        support_attacker=[eq_i_orig],
        support_defender=[eq_j_orig],
        indifference_equations=[eq_label],
        has_pure_equilibrium=True,
        pure_equilibria=pure_eq_orig,
        strategies_eliminees=eliminated,
        is_robust=True,
        indifference_check={"attacker": [round(game_value, 4)]},
        valeur_securite_attaquant=round(game_value, 4),
        valeur_securite_defenseur=round(game_value, 4),
        minimax_gap=0.0,                       # [P1] gap nul par définition
        best_response_attacker=eq_i_orig,      # [P1] meilleure réponse = équilibre
        best_response_defender=eq_j_orig,      # [P1] idem côté défenseur
        attack_type=attack_type,               # [P1]
        defense_type=defense_type,             # [P1]
    )


# ── LP Maximin / Minimax (inchangé, commentaires enrichis) ───

def solve_lp_explicit(matrix: np.ndarray) -> dict:
    """Résout les deux LP avec contraintes ligne-par-ligne (forme pédagogique).

    ┌─────────────────────────────────────────────────────────┐
    │  Programme de l'Attaquant — Maximin                     │
    │                                                         │
    │  max  w                                                 │
    │  s.c. Σ_i x_i · M[i,j] ≥ w   ∀ j  (sécurité/colonne) │
    │       Σ_i x_i = 1                                      │
    │       x_i ≥ 0                                          │
    │                                                         │
    │  Interprétation : w est le gain MINIMUM que l'attaquant │
    │  peut garantir quelle que soit la stratégie du défenseur.│
    │  Il cherche à MAXIMISER ce plancher.                    │
    └─────────────────────────────────────────────────────────┘

    ┌─────────────────────────────────────────────────────────┐
    │  Programme du Défenseur — Minimax                       │
    │                                                         │
    │  min  v                                                 │
    │  s.c. Σ_j y_j · M[i,j] ≤ v   ∀ i  (borne/ligne)      │
    │       Σ_j y_j = 1                                      │
    │       y_j ≥ 0                                          │
    │                                                         │
    │  Interprétation : v est la perte MAXIMALE que le         │
    │  défenseur peut tolérer.  Il cherche à MINIMISER ce     │
    │  plafond.                                               │
    └─────────────────────────────────────────────────────────┘

    Théorème minimax (von Neumann, 1928) :
        w* = v*  pour tout jeu fini à somme nulle.
    """
    n_rows, n_cols = matrix.shape

    # ── Programme de l'Attaquant (Maximin) ──────────────────
    x = cp.Variable(n_rows, nonneg=True)   # x[i] = prob. d'attaquer le nœud i
    w = cp.Variable()                       # w    = gain minimum garanti

    constraints_att = [cp.sum(x) == 1]     # les probabilités somment à 1
    for j in range(n_cols):
        # Pour chaque colonne j (stratégie pure du défenseur) :
        # le gain espéré de x face à la colonne pure j doit dépasser w.
        # C'est la contrainte "sécurité" : x doit être bon même dans le pire cas.
        constraints_att.append(
            cp.sum([x[i] * float(matrix[i, j]) for i in range(n_rows)]) >= w
        )

    prob_att = cp.Problem(cp.Maximize(w), constraints_att)
    prob_att.solve(solver=cp.SCS, verbose=False)

    attacker_strategy    = np.array(x.value, dtype=float).flatten()
    security_value_att   = float(w.value)   # w* : niveau de sécurité attaquant

    # ── Programme du Défenseur (Minimax) ────────────────────
    y = cp.Variable(n_cols, nonneg=True)   # y[j] = prob. de défendre le nœud j
    v = cp.Variable()                       # v    = perte maximale tolérée

    constraints_def = [cp.sum(y) == 1]
    for i in range(n_rows):
        # Pour chaque ligne i (stratégie pure de l'attaquant) :
        # le gain espéré de l'attaquant face à y (si l'attaquant joue i pur)
        # doit rester sous le plafond v.
        constraints_def.append(
            cp.sum([y[j] * float(matrix[i, j]) for j in range(n_cols)]) <= v
        )

    prob_def = cp.Problem(cp.Minimize(v), constraints_def)
    prob_def.solve(solver=cp.SCS, verbose=False)

    defender_strategy    = np.array(y.value, dtype=float).flatten()
    security_value_def   = float(v.value)   # v* : niveau de sécurité défenseur

    # ── Nettoyage et re-normalisation ────────────────────────
    # Le solveur SCS peut renvoyer de très petites valeurs négatives
    # (artefacts numériques).  On les met à 0 puis on renormalise.
    attacker_strategy = np.where(attacker_strategy < 1e-6, 0.0, attacker_strategy)
    defender_strategy = np.where(defender_strategy < 1e-6, 0.0, defender_strategy)

    att_sum = attacker_strategy.sum()
    def_sum = defender_strategy.sum()
    if att_sum > 0:
        attacker_strategy /= att_sum
    if def_sum > 0:
        defender_strategy /= def_sum

    # Valeur du jeu = moyenne des deux niveaux (en théorie ils sont égaux,
    # mais SCS introduit un petit écart numérique).
    game_value = (security_value_att + security_value_def) / 2.0

    return {
        "attacker_strategy":      attacker_strategy,
        "defender_strategy":      defender_strategy,
        "game_value":             game_value,
        "security_value_attacker": security_value_att,
        "security_value_defender": security_value_def,
    }


# ── Validation par indifférence (inchangé) ───────────────────

def validate_indifference(
    matrix: np.ndarray,
    attacker_strategy: np.ndarray,
    defender_strategy: np.ndarray,
    game_value: float,
    support_att: list[int],
    support_def: list[int],
) -> tuple[bool, dict[str, list[float]]]:
    """Vérifie le principe d'indifférence sur le support de chaque joueur.

    PRINCIPE D'INDIFFÉRENCE (théorème fondamental des jeux mixtes) :
    ────────────────────────────────────────────────────────────────
    À l'équilibre de Nash mixte, chaque joueur doit être INDIFFÉRENT
    entre toutes les actions de son support (les actions jouées avec
    probabilité > 0).  Si ce n'est pas le cas, il aurait intérêt à
    dévier vers la meilleure action → contradiction avec l'équilibre.

    Formellement :
      ∀ i ∈ support_att :  Σ_j def[j] · M[i,j] = v*  (valeur du jeu)
      ∀ j ∈ support_def :  Σ_i att[i] · M[i,j] = v*

    Ce test est notre "double vérification" de la solution LP.
    Un écart > INDIFFERENCE_TOL signale un problème numérique.
    """
    check_att: list[float] = []
    for i in support_att:
        # Gain espéré de l'action pure i de l'attaquant face à la stratégie
        # mixte du défenseur.  Doit être ≈ game_value.
        expected = float(np.dot(defender_strategy, matrix[i, :]))
        check_att.append(round(expected, 6))

    check_def: list[float] = []
    for j in support_def:
        # Gain espéré de l'attaquant quand le défenseur joue la pure j face
        # à la stratégie mixte de l'attaquant.  Doit aussi être ≈ game_value.
        expected = float(np.dot(attacker_strategy, matrix[:, j]))
        check_def.append(round(expected, 6))

    all_values = check_att + check_def
    is_robust  = all(abs(val - game_value) < INDIFFERENCE_TOL for val in all_values)

    return is_robust, {"attacker": check_att, "defender": check_def}


# ╔══════════════════════════════════════════════════════════════╗
# ║  [P1]  MEILLEURES RÉPONSES PURES                           ║
# ╚══════════════════════════════════════════════════════════════╝

def compute_best_responses(
    matrix: np.ndarray,
    attacker_strategy: np.ndarray,
    defender_strategy: np.ndarray,
) -> tuple[int, int]:
    """[P1] Calcule les meilleures réponses pures des deux joueurs.

    DÉFINITION :
    ────────────
    La meilleure réponse pure d'un joueur est l'action qui maximise (ou
    minimise) son gain espéré face à la stratégie MIXTE de l'adversaire.

    Pour l'attaquant face à la stratégie mixte y du défenseur :
        BR_A(y) = argmax_i  Σ_j y[j] · M[i,j]
               = argmax_i  M · y  (produit matrice-vecteur)

    Pour le défenseur face à la stratégie mixte x de l'attaquant :
        BR_D(x) = argmin_j  Σ_i x[i] · M[i,j]
               = argmin_j  x · M  (produit vecteur-matrice)

    INTERPRÉTATION POUR LA SOUTENANCE :
    ────────────────────────────────────
    À l'équilibre de Nash mixte, la meilleure réponse pure de l'attaquant
    EST dans son support (sinon il déviait vers elle).  Idem pour le
    défenseur.  Si best_response_attacker n'est pas dans support_attacker,
    c'est un signe d'instabilité numérique.

    Retourne :
        (br_attacker, br_defender) : indices dans l'espace ORIGINAL
    """
    # ── Meilleure réponse de l'attaquant ─────────────────────
    # Pour chaque action pure i, calculer le gain espéré face à y :
    #   expected_gain[i] = Σ_j defender_strategy[j] * matrix[i,j]
    #                    = (matrix @ defender_strategy)[i]
    expected_gains_attacker = matrix @ defender_strategy   # vecteur (n_rows,)
    br_attacker = int(np.argmax(expected_gains_attacker))

    # ── Meilleure réponse du défenseur ───────────────────────
    # Pour chaque action pure j, calculer le gain espéré de l'attaquant
    # si le défenseur joue j pur :
    #   expected_gain_if_j[j] = Σ_i attacker_strategy[i] * matrix[i,j]
    #                         = (attacker_strategy @ matrix)[j]
    # Le défenseur minimise → il choisit le j avec le gain attendu le plus faible.
    expected_gains_defender = attacker_strategy @ matrix   # vecteur (n_cols,)
    br_defender = int(np.argmin(expected_gains_defender))

    return br_attacker, br_defender


# ── Équations d'indifférence (commentaires enrichis) ─────────

def build_indifference_equations(
    matrix: np.ndarray,
    support_att: list[int],
    support_def: list[int],
    labels_a: list[str],
    labels_d: list[str],
    game_value: float,
) -> list[str]:
    """Génère les équations d'indifférence pour chaque action du support.

    Format produit :
        U_A(Attaque N2, q) = 3.12·q1 + 4.87·q3 = 4.0000

    Où q_j est la probabilité que le défenseur joue l'action j.
    Ces équations expriment que l'attaquant est indifférent entre
    toutes ses actions actives (support) à l'équilibre.

    Seules les colonnes du support_def apparaissent dans les termes
    (les probabilités hors support sont nulles, donc leurs termes
    seraient × 0 — on les omet pour la lisibilité).
    """
    equations: list[str] = []
    for i in support_att:
        # Construire les termes : coeff·q_j pour j dans le support défenseur
        terms = [
            f"{round(matrix[i, j], 2)}·q{j}"
            for j in support_def
        ]
        lhs = f"U_A({labels_a[i]}, q) = " + " + ".join(terms)
        equations.append(f"{lhs} = {round(game_value, 4)}")
    return equations


# ╔══════════════════════════════════════════════════════════════╗
# ║  PIPELINE PRINCIPAL solve_full (intègre tous les apports P1)║
# ╚══════════════════════════════════════════════════════════════╝

def solve_full(
    nodes: list[Node],
    budget_a: float,
    budget_d: float,
    attack_type: str = "malware",
    defense_type: str = "firewall",
    edges: list[Edge] | None = None,   # [P1-FIX] arêtes réelles
) -> NashResult:
    """Pipeline complet de résolution du jeu attaquant/défenseur.

    Étapes :
      1.  Construction de la matrice originale (Tullock + BFS spillover + types)
      2.  Élimination itérative des stratégies STRICTEMENT dominées (tol numérique)
      3.  Early-exit si équilibre pur trouvé dans la matrice réduite
      4.  LP Maximin/Minimax explicites sur la matrice réduite
      5.  Ré-injection des stratégies dans l'espace original
      6.  [P1] Calcul du gap minimax  |v* - w*|
      7.  [P1] Calcul des meilleures réponses pures
      8.  Validation par indifférence (is_robust)
      9.  Construction et retour de NashResult
    """
    # ── Étape 1 : matrice originale ──────────────────────────
    # [P1-FIX] On passe edges pour que build_payoff_matrix calcule
    # les vraies distances BFS au lieu de l'heuristique par layer.
    orig_matrix, labels_a_orig, labels_d_orig = build_payoff_matrix(
        nodes, budget_a, budget_d, attack_type, defense_type, edges
    )
    n_orig = len(nodes)

    # ── Étape 2 : élagage par dominance faible ───────────────
    reduced_matrix, labels_a_red, labels_d_red, eliminated = eliminate_dominated(
        orig_matrix, labels_a_orig, labels_d_orig
    )

    # Reconstruction des masques d'index pour revenir à l'espace original
    # après que la matrice réduite a été produite
    row_mask = [labels_a_orig.index(la) for la in labels_a_red]
    col_mask = [labels_d_orig.index(ld) for ld in labels_d_red]

    # ── Étape 3 : early-exit équilibre pur ───────────────────
    pure_eq_red = find_pure_equilibria(reduced_matrix)
    if pure_eq_red:
        # La matrice réduite a un point-selle : pas besoin de LP.
        game_value = float(reduced_matrix[pure_eq_red[0][0], pure_eq_red[0][1]])
        return build_pure_nash_result(
            orig_matrix, reduced_matrix,
            row_mask, col_mask,
            pure_eq_red,
            labels_a_orig, labels_d_orig,
            labels_a_red, labels_d_red,
            eliminated, game_value,
            attack_type, defense_type,   # [P1]
        )

    # ── Étape 4 : LP explicites sur la matrice réduite ───────
    lp_result = solve_lp_explicit(reduced_matrix)

    att_strat_red = lp_result["attacker_strategy"]   # taille len(row_mask)
    def_strat_red = lp_result["defender_strategy"]   # taille len(col_mask)
    game_value    = lp_result["game_value"]
    sec_att       = lp_result["security_value_attacker"]
    sec_def       = lp_result["security_value_defender"]

    # ── Étape 5 : ré-injection dans l'espace original ────────
    # Les actions éliminées restent à probabilité 0.
    att_strat_orig = np.zeros(n_orig)
    def_strat_orig = np.zeros(n_orig)
    for local_i, orig_i in enumerate(row_mask):
        att_strat_orig[orig_i] = att_strat_red[local_i]
    for local_j, orig_j in enumerate(col_mask):
        def_strat_orig[orig_j] = def_strat_red[local_j]

    support_att_orig = [orig_i for orig_i in row_mask if att_strat_orig[orig_i] > 1e-6]
    support_def_orig = [orig_j for orig_j in col_mask if def_strat_orig[orig_j] > 1e-6]

    # ── [P1] Étape 6 : gap minimax ───────────────────────────
    # En théorie : w* == v*  (théorème minimax de von Neumann).
    # En pratique SCS peut donner un petit écart.  On l'expose
    # pour que le frontend puisse signaler une anomalie si > MINIMAX_GAP_TOL.
    minimax_gap = abs(sec_def - sec_att)

    # ── [P1] Étape 7 : meilleures réponses pures ─────────────
    # Calculées sur la matrice ORIGINALE avec les stratégies ré-injectées.
    # Ainsi les nœuds éliminés peuvent être best_response si le solveur
    # a mal convergé (signal d'alerte utile).
    br_att, br_def = compute_best_responses(
        orig_matrix, att_strat_orig, def_strat_orig
    )

    # ── Étape 8 : validation par indifférence ────────────────
    is_robust, indiff_check = validate_indifference(
        orig_matrix, att_strat_orig, def_strat_orig,
        game_value, support_att_orig, support_def_orig,
    )

    # ── Étape 9 : équations + assemblage NashResult ──────────
    equations = build_indifference_equations(
        orig_matrix, support_att_orig, support_def_orig,
        labels_a_orig, labels_d_orig, game_value,
    )

    # Vérification équilibre pur sur la matrice ORIGINALE
    # (la matrice réduite pouvait ne pas avoir de point-selle, mais
    # la matrice originale peut en avoir un — peu probable mais on vérifie)
    pure_eq_orig_check = find_pure_equilibria(orig_matrix)

    return NashResult(
        payoff_matrix=orig_matrix.round(4).tolist(),
        action_labels_attacker=labels_a_orig,
        action_labels_defender=labels_d_orig,
        attacker_strategy=[round(float(p), 6) for p in att_strat_orig],
        defender_strategy=[round(float(p), 6) for p in def_strat_orig],
        game_value=round(game_value, 4),
        support_attacker=support_att_orig,
        support_defender=support_def_orig,
        indifference_equations=equations,
        has_pure_equilibrium=len(pure_eq_orig_check) > 0,
        pure_equilibria=pure_eq_orig_check,
        strategies_eliminees=eliminated,
        is_robust=is_robust,
        indifference_check=indiff_check,
        valeur_securite_attaquant=round(sec_att, 4),
        valeur_securite_defenseur=round(sec_def, 4),
        minimax_gap=round(minimax_gap, 6),        # [P1]
        best_response_attacker=br_att,            # [P1]
        best_response_defender=br_def,            # [P1]
        attack_type=attack_type,                  # [P1]
        defense_type=defense_type,                # [P1]
    )


# ──────────────────── Simulation Monte Carlo ─────────────────

def _build_defender_distribution(
    strategy: str,
    nodes: list[Node],
    matrix: np.ndarray,
    nash_def: np.ndarray,
) -> np.ndarray:
    """Construit la distribution de probabilités du défenseur.

    Stratégies disponibles :
      - nash        : stratégie mixte optimale (issue du LP)
      - random      : uniforme 1/n sur tous les nœuds
      - fixed       : tout le budget sur le nœud qui minimise le gain max
                      de l'attaquant (minimax pur — worst-case optimal)
      - proportional: proportionnelle à la valeur des nœuds
                      (heuristique intuitive mais sous-optimale)
    """
    n = len(nodes)

    if strategy == "nash":
        return nash_def

    if strategy == "random":
        # Défenseur naïf : pas d'information sur les préférences de l'attaquant
        return np.ones(n) / n

    if strategy == "fixed":
        # Défenseur prudent : choisit le nœud j* qui minimise
        # le gain maximum que l'attaquant peut espérer
        # (minimax pur — colonne dont le max de ligne est le plus faible)
        worst_case_per_col = matrix.max(axis=0)   # max de chaque colonne
        best_col = int(np.argmin(worst_case_per_col))
        dist = np.zeros(n)
        dist[best_col] = 1.0
        return dist

    if strategy == "proportional":
        # Défenseur intuitif : protège plus les nœuds qui valent plus cher
        values = np.array([nd.value for nd in nodes])
        return values / values.sum()

    return np.ones(n) / n


def simulate_game(
    nodes: list[Node],
    budget_a: float,
    budget_d: float,
    strategy: str,
    n_rounds: int,
    seed: int | None,
    attack_type: str = "malware",
    defense_type: str = "firewall",
    edges: list[Edge] | None = None,   # [P1-FIX]
) -> SimulationResponse:
    """Simule n_rounds du jeu avec la stratégie de défense spécifiée.

    L'attaquant joue TOUJOURS sa stratégie Nash optimale.
    Le défenseur joue selon le paramètre `strategy`.
    """
    rng = np.random.default_rng(seed)

    # [P1-FIX] On passe edges pour la vraie distance BFS
    matrix, _, _ = build_payoff_matrix(
        nodes, budget_a, budget_d, attack_type, defense_type, edges
    )

    lp_result  = solve_lp_explicit(matrix)
    att_dist   = lp_result["attacker_strategy"]
    game_value = lp_result["game_value"]
    def_dist   = _build_defender_distribution(
        strategy, nodes, matrix, lp_result["defender_strategy"]
    )

    n        = len(nodes)
    actions_a = np.arange(n)
    rounds: list[RoundResult] = []
    payoffs: list[float]      = []
    cumulative = 0.0

    for t in range(n_rounds):
        a_action = int(rng.choice(actions_a, p=att_dist))
        d_action = int(rng.choice(actions_a, p=def_dist))
        payoff   = float(matrix[a_action, d_action])
        cumulative += payoff
        payoffs.append(payoff)
        rounds.append(RoundResult(
            t=t,
            attacker_action=a_action,
            defender_action=d_action,
            payoff=round(payoff, 4),
            cumulative_payoff=round(cumulative, 4),
        ))

    payoffs_arr = np.array(payoffs)
    mean        = float(payoffs_arr.mean())
    std         = float(payoffs_arr.std())
    ci_half     = 1.96 * std / math.sqrt(n_rounds)

    counts, bin_edges = np.histogram(payoffs_arr, bins=20)
    distribution = {
        f"{bin_edges[i]:.2f}-{bin_edges[i+1]:.2f}": int(counts[i])
        for i in range(len(counts))
    }

    return SimulationResponse(
        strategy_used=strategy,
        rounds=rounds,
        empirical_mean=round(mean, 4),
        theoretical_value=round(game_value, 4),
        std_deviation=round(std, 4),
        confidence_interval_95=(round(mean - ci_half, 4), round(mean + ci_half, 4)),
        payoff_distribution=distribution,
    )


def compare_strategies(
    nodes: list[Node],
    budget_a: float,
    budget_d: float,
    n_rounds: int,
    seed: int | None,
    attack_type: str = "malware",
    defense_type: str = "firewall",
    edges: list[Edge] | None = None,   # [P1-FIX]
) -> ComparisonResponse:
    """Lance les 4 simulations et compare les pertes cumulées du défenseur."""
    strategy_names = ["nash", "random", "fixed", "proportional"]
    display_names  = {
        "nash":         "Nash (optimale)",
        "random":       "Aléatoire uniforme",
        "fixed":        "Fixe (minimax pur)",
        "proportional": "Proportionnelle",
    }

    results: list[StrategyComparison] = []
    nash_mean: float | None = None

    for strat in strategy_names:
        # Seed décalé par stratégie pour éviter des corrélations artificielles
        s = (seed + hash(strat)) % (2**31) if seed is not None else None
        sim = simulate_game(
            nodes, budget_a, budget_d, strat, n_rounds, s,
            attack_type, defense_type, edges   # [P1-FIX]
        )
        cum_losses = [r.cumulative_payoff for r in sim.rounds]
        if strat == "nash":
            nash_mean = sim.empirical_mean
        results.append(StrategyComparison(
            name=display_names[strat],
            mean_loss=round(sim.empirical_mean, 4),
            std=sim.std_deviation,
            cumulative_losses=cum_losses,
            gain_vs_nash_percent=0.0,
        ))

    # Calcul du gain/perte relatif par rapport à Nash
    if nash_mean is not None and nash_mean != 0:
        for r in results:
            if r.name != display_names["nash"]:
                # Positif = pire que Nash (perte plus élevée pour le défenseur)
                r.gain_vs_nash_percent = round(
                    ((r.mean_loss - nash_mean) / nash_mean) * 100, 2
                )

    return ComparisonResponse(strategies=results)


# ──────────────────────── Endpoints ───────────────────────────

@app.post("/api/generate", response_model=NetworkResponse)
def api_generate(config: NetworkConfig) -> NetworkResponse:
    """Génère un réseau d'entreprise à trois couches."""
    return generate_network(config)


@app.post("/api/solve", response_model=NashResult)
def api_solve(req: PayoffMatrixRequest) -> NashResult:
    """[P1] Construit la matrice enrichie et résout l'équilibre de Nash.

    Accepte désormais edges, attack_type et defense_type dans le corps de la requête.
    Les edges sont utilisées pour calculer les vraies distances BFS (spillover).
    """
    return solve_full(
        req.nodes,
        req.budget_attacker,
        req.budget_defender,
        req.attack_type,
        req.defense_type,
        req.edges,          # [P1-FIX] transmission des arêtes réelles
    )


@app.post("/api/simulate", response_model=SimulationResponse)
def api_simulate(req: SimulationRequest) -> SimulationResponse:
    """Simule N rounds avec la stratégie de défense choisie."""
    return simulate_game(
        req.nodes, req.budget_attacker, req.budget_defender,
        req.strategy, req.n_rounds, req.seed,
        req.attack_type, req.defense_type,
        req.edges,   # [P1-FIX]
    )


@app.post("/api/compare", response_model=ComparisonResponse)
def api_compare(req: ComparisonRequest) -> ComparisonResponse:
    """Compare les 4 stratégies de défense sur N rounds."""
    return compare_strategies(
        req.nodes, req.budget_attacker, req.budget_defender,
        req.n_rounds, req.seed,
        req.attack_type, req.defense_type,
        req.edges,   # [P1-FIX]
    )

