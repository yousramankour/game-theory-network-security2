# Game Theory Network Security

Simulation d'un jeu attaquant vs défenseur dans un réseau informatique d'entreprise.  
TP de Théorie des Jeux — Sprint 1 : génération et visualisation du réseau.

## Prérequis

- Python 3.11+
- Node 18+

## Installation & lancement

### Backend

```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --reload
```

Le serveur démarre sur http://localhost:8000.

### Frontend

```bash
cd frontend
npm install
npm run dev
```

Ouvrir http://localhost:5173 dans le navigateur.
