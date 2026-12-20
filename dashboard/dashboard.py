#!/usr/bin/env python3
"""
Tableau de bord Flask pour Suricata (lab IDS/IPS).

Lit /var/log/suricata/eve.json et affiche, en direct :
  - le mode actif (IDS ou IPS)
  - le nombre total d'alertes, les paquets bloqués, les paquets détectés, les IP suspectes
  - le tableau des dernières alertes

Port : 5000 · rafraîchissement automatique : toutes les 5 secondes.

NOTE : la VM d'origine de ce projet n'existe plus. Ce script est une version
reconstruite en décembre 2026 à partir des captures d'écran du rapport
(il reproduit les mêmes indicateurs et le même comportement), pas le fichier d'origine.

Lancement (il faut pouvoir lire eve.json, donc sudo) :
    sudo python3 dashboard.py
Puis ouvrir http://127.0.0.1:5000
"""

import json
import os
import subprocess
from collections import deque

from flask import Flask, jsonify, render_template_string

EVE_JSON = os.environ.get("EVE_JSON", "/var/log/suricata/eve.json")
MAX_LIGNES = 20000      # on ne relit que la fin du fichier
MAX_AFFICHEES = 50      # nombre d'alertes affichées dans le tableau
REFRESH_SECONDS = 5

app = Flask(__name__)


def mode_actif():
    """IPS si Suricata tourne avec l'option -q (NFQUEUE), sinon IDS."""
    try:
        sortie = subprocess.run(
            ["pgrep", "-a", "suricata"], capture_output=True, text=True, timeout=3
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return "INCONNU"
    if not sortie.strip():
        return "ARRETE"
    return "IPS" if " -q " in sortie else "IDS"


def lire_alertes():
    """Retourne les alertes de la fin de eve.json (de la plus récente à la plus ancienne)."""
    alertes = []
    try:
        with open(EVE_JSON, "r", encoding="utf-8", errors="replace") as f:
            for ligne in deque(f, maxlen=MAX_LIGNES):
                try:
                    evt = json.loads(ligne)
                except json.JSONDecodeError:
                    continue
                if evt.get("event_type") != "alert":
                    continue
                a = evt.get("alert", {})
                alertes.append(
                    {
                        "horodatage": evt.get("timestamp", "")[:19].replace("T", " "),
                        "signature": a.get("signature", "?"),
                        "action": a.get("action", "?"),
                        "source": evt.get("src_ip", "?"),
                        "destination": evt.get("dest_ip", "?"),
                        "proto": evt.get("proto", "?"),
                    }
                )
    except FileNotFoundError:
        pass
    alertes.reverse()
    return alertes


@app.route("/api/stats")
def stats():
    alertes = lire_alertes()
    bloquees = sum(1 for a in alertes if a["action"] in ("blocked", "drop"))
    detectees = sum(1 for a in alertes if a["action"] == "allowed")
    ips = {a["source"] for a in alertes}
    top = {}
    for a in alertes:
        top[a["signature"]] = top.get(a["signature"], 0) + 1
    return jsonify(
        mode=mode_actif(),
        total=len(alertes),
        bloquees=bloquees,
        detectees=detectees,
        ips_suspectes=len(ips),
        top_signatures=sorted(top.items(), key=lambda x: -x[1])[:10],
        alertes=alertes[:MAX_AFFICHEES],
    )


PAGE = """
<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<title>Suricata Dashboard</title>
<style>
  body { background:#0f172a; color:#e2e8f0; font-family:system-ui,sans-serif; margin:0; padding:24px; text-align:center; }
  h1 { color:#60a5fa; margin-bottom:4px; }
  .sous-titre { color:#94a3b8; margin-bottom:20px; }
  #mode { display:inline-block; padding:12px 28px; border-radius:10px; font-weight:bold; margin-bottom:24px; border:2px solid; }
  .ips { color:#f87171; border-color:#f87171; }
  .ids { color:#fbbf24; border-color:#fbbf24; }
  .autre { color:#94a3b8; border-color:#94a3b8; }
  .cartes { display:flex; gap:16px; justify-content:center; flex-wrap:wrap; margin-bottom:24px; }
  .carte { background:#1e293b; border-radius:12px; padding:16px 28px; min-width:150px; }
  .carte .valeur { font-size:2.2em; font-weight:bold; }
  table { margin:auto; border-collapse:collapse; width:100%; max-width:1100px; background:#1e293b; border-radius:10px; overflow:hidden; }
  th { color:#60a5fa; text-align:left; padding:10px; border-bottom:1px solid #334155; }
  td { text-align:left; padding:8px 10px; border-bottom:1px solid #263248; font-size:0.9em; }
  .badge { padding:2px 8px; border-radius:6px; font-size:0.8em; }
  .b-blocked { background:#7f1d1d; color:#fecaca; }
  .b-allowed { background:#78350f; color:#fde68a; }
</style>
</head>
<body>
  <h1>🛡️ Suricata Dashboard</h1>
  <div class="sous-titre">Rafraîchissement automatique toutes les {{ refresh }} secondes</div>
  <div id="mode" class="autre">…</div>
  <div class="cartes">
    <div class="carte"><div>Total alertes</div><div class="valeur" id="total" style="color:#60a5fa">0</div></div>
    <div class="carte"><div>Bloquées (DROP)</div><div class="valeur" id="bloquees" style="color:#f87171">0</div></div>
    <div class="carte"><div>Détectées</div><div class="valeur" id="detectees" style="color:#fbbf24">0</div></div>
    <div class="carte"><div>IP suspectes</div><div class="valeur" id="ips" style="color:#c084fc">0</div></div>
  </div>
  <table>
    <thead><tr><th>Horodatage</th><th>Signature</th><th>Action</th><th>Source</th><th>Destination</th><th>Proto</th></tr></thead>
    <tbody id="corps"></tbody>
  </table>
<script>
function esc(s){ return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
async function maj(){
  try {
    const r = await fetch('/api/stats'); const d = await r.json();
    const m = document.getElementById('mode');
    m.className = d.mode === 'IPS' ? 'ips' : (d.mode === 'IDS' ? 'ids' : 'autre');
    m.textContent = d.mode === 'IPS' ? '🔴 MODE IPS ACTIF — Blocage en temps réel'
                  : d.mode === 'IDS' ? '🟡 MODE IDS ACTIF — Détection uniquement'
                  : 'Suricata : ' + d.mode;
    document.getElementById('total').textContent = d.total;
    document.getElementById('bloquees').textContent = d.bloquees;
    document.getElementById('detectees').textContent = d.detectees;
    document.getElementById('ips').textContent = d.ips_suspectes;
    document.getElementById('corps').innerHTML = d.alertes.map(a => {
      const bloque = (a.action === 'blocked' || a.action === 'drop');
      return '<tr><td>' + esc(a.horodatage) + '</td><td>' + esc(a.signature) + '</td>' +
             '<td><span class="badge ' + (bloque ? 'b-blocked' : 'b-allowed') + '">' + (bloque ? 'BLOQUÉ' : 'ALERTE') + '</span></td>' +
             '<td>' + esc(a.source) + '</td><td>' + esc(a.destination) + '</td><td>' + esc(a.proto) + '</td></tr>';
    }).join('');
  } catch (e) { console.error(e); }
}
maj(); setInterval(maj, {{ refresh }} * 1000);
</script>
</body>
</html>
"""


@app.route("/")
def index():
    return render_template_string(PAGE, refresh=REFRESH_SECONDS)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
