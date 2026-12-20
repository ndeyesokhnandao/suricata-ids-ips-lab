# 🛡️ Lab IDS/IPS avec Suricata

> Un IDS, c'est une caméra de surveillance : il voit tout, mais il ne peut rien arrêter.
> Un IPS, c'est un vigile : il voit l'intrus **et** il lui ferme la porte.
> Ce lab met les deux côte à côte, avec un attaquant Kali qui ne comprend pas pourquoi plus rien ne répond. 😌

Projet réalisé dans le cadre du cours d'administration et sécurité système (ESP Dakar, DIC2-SSI, année 2025-2026).

---

## 🎯 Objectif

- Comprendre concrètement la différence entre **IDS** (détection passive) et **IPS** (blocage actif)
- Installer et configurer **Suricata** dans les deux modes
- Écrire mes **propres règles** de détection
- Simuler des attaques avec **Nmap**, puis lire les logs pour voir ce que Suricata a vu
- Construire un petit **tableau de bord Flask** pour suivre les alertes en direct

---

## 🧱 Architecture du lab

```
   ┌──────────────┐        Nmap / ping         ┌──────────────────────────┐
   │  Kali Linux  │  ───────────────────────►  │   Ubuntu Server          │
   │ (attaquant)  │                            │   Suricata (IDS / IPS)   │
   │ 10.152.65.73 │                            │   10.152.75.19           │
   └──────────────┘                            │   eve.json · Dashboard   │
                                               └──────────────────────────┘
          Deux machines virtuelles (VirtualBox), réseau en mode pont
```

| Élément | Choix |
|---|---|
| Système cible | Ubuntu Server 24.04 (VirtualBox), administré à distance en SSH |
| Moteur de détection | Suricata 7.0.3, règles **ET/Open** (plus de 50 000) + règles personnalisées |
| Mode IPS | **NFQUEUE** (file 0) + redirection `iptables` |
| Attaquant | Kali Linux, avec Nmap |
| Analyse des logs | `eve.json` filtré avec `jq` |
| Visualisation | Dashboard Python **Flask** (port 5000, rafraîchi toutes les 5 secondes) |

---

## ⚙️ Installation et configuration

Suricata et `jq` installés, puis téléchargement des règles ET/Open avec `suricata-update` :

![Vérification de l'installation](images/01-verification-installation.png)
![Téléchargement des règles ET/Open](images/02-suricata-update-regles-et-open.png)

Dans `suricata.yaml`, on déclare le réseau à protéger (`HOME_NET`) et l'interface à écouter :

![HOME_NET](images/03-home-net.png)
![Interface réseau](images/04-interface-reseau.png)

---

## 📜 Mes règles

Fichier complet : [`rules/local.rules`](rules/local.rules)

| SID | Action | Ce qu'elle fait |
|---|---|---|
| 1000001 | `alert` | Signale tout ping (ICMP) vers le réseau protégé |
| 1000002 | `drop` | Bloque une source qui envoie **5 paquets SYN en 3 secondes** (signature d'un scan Nmap) |
| 1000003 | `drop` | Bloque tout le TCP entrant, règle volontairement large pour la démo |

![Règles personnalisées](images/05-regles-personnalisees.png)

> ⚠️ La règle 1000003 est un marteau-pilon : parfaite pour une démo, à éviter en production, car elle bloquerait aussi les gens légitimes.

---

## 🧪 Ce que j'ai testé, et ce qui s'est passé

### 1. Mode IDS : Suricata regarde, mais ne touche à rien

Un ping, puis un `nmap -A -T4` depuis Kali. Tout passe : 0 % de perte, tous les services sont découverts (FTP, DNS, HTTP, Kerberos, Samba, LDAP, SSH…). Suricata génère les alertes en direct, avec l'action `allowed`. Le trafic passe, l'alerte est juste très polie.

![Ping en mode IDS](images/06-ids-ping-0-perte.png)
![Nmap en mode IDS](images/07-ids-nmap-scan-complet.png)
![Alertes allowed](images/08-ids-alertes-allowed.png)

Le dashboard confirme : mode IDS, **0 paquet bloqué**.

![Dashboard en mode IDS](images/09-ids-dashboard.png)

### 2. Mode IPS : Suricata ferme la porte

Suricata est relancé en NFQUEUE (`-q 0`), et `iptables` envoie tout le trafic vers lui. Les deux premières règles laissent passer le SSH (port 2222) pour ne pas se couper soi-même l'accès.

![NFQUEUE et iptables](images/10-ips-nfqueue-iptables.png)

Même ping depuis Kali : cette fois, **100 % de perte** (4 envoyés, 0 reçu). Aucun paquet n'arrive jusqu'à Ubuntu.

![Ping en mode IPS](images/11-ips-ping-100-perte.png)

Les alertes passent de `allowed` à `blocked` :

![Alertes blocked](images/12-ips-alertes-blocked.png)

### 3. Les chiffres

Top des signatures sur l'analyse finale des logs :

- **4 002** occurrences de `TRAFIC ATTAQUANT BLOQUE`
- **9** déclenchements de `SCAN NMAP BLOQUE PAR IPS`

![Top des signatures](images/13-top-signatures.png)

---

## 📊 Le tableau de bord

Un petit dashboard Flask lit `eve.json` et affiche en direct le mode actif, le total d'alertes, les paquets bloqués, les paquets détectés, les IP suspectes et le tableau des dernières alertes.

![Dashboard en mode IPS](images/14-ips-dashboard.png)

> 📝 **Petite précision honnête.** La machine virtuelle d'origine n'existe plus, et mon script `dashboard.py` d'origine avec elle. La version du dépôt est une **reconstruction** faite en décembre 2026 à partir de mes captures d'écran : mêmes indicateurs, même comportement, mais ce n'est pas le fichier d'origine. Le code est dans [`dashboard/dashboard.py`](dashboard/dashboard.py).

---

## 🔍 Analyser les logs

Top 10 des signatures déclenchées :

```bash
sudo cat /var/log/suricata/eve.json | jq -r 'select(.event_type=="alert") | .alert.signature' | sort | uniq -c | sort -rn | head -10
```

Toutes les commandes (installation, configuration, IDS, IPS, analyse) sont dans le [guide pas à pas](docs/guide-pas-a-pas.md).

---

## 📚 Ce que j'ai appris

- **Faire des snapshots avant de toucher quoi que ce soit.** J'ai supprimé par accident des fichiers de configuration critiques, et j'ai dû tout reconstruire sur une autre machine, administrée entièrement en SSH. Depuis, les snapshots de VM font partie de ma routine.
- **En mode IPS, on peut se couper la branche sur laquelle on est assis.** J'ai laissé passer le SSH avant de rediriger le reste vers Suricata. Sinon, plus d'accès à la machine.
- **Un pare-feu ne suffit pas.** Un IDS/IPS ajoute une couche qui lit le contenu et le comportement du trafic, pas seulement les ports.
- **Une règle trop large bloque aussi les gentils.** Le réglage des seuils est tout l'art de la détection.

---

## 🚀 Pistes d'amélioration

- Envoyer les alertes de Suricata vers un **SIEM** (Wazuh, par exemple)
- Ajouter des règles pour d'autres attaques : injection SQL, XSS
- Recevoir les alertes par mail ou sur Slack
- Tester les **faux positifs** et affiner les seuils
- Passer en multi-threads pour les performances

---

## 🗂️ Contenu du dépôt

```
.
├── README.md
├── rules/
│   └── local.rules            ← mes règles personnalisées
├── docs/
│   └── guide-pas-a-pas.md     ← installation, IDS, IPS, analyse des logs
├── dashboard/
│   └── dashboard.py           ← tableau de bord Flask (version reconstruite)
└── images/                    ← captures d'écran du lab
```

---

## ⚠️ À lire avant de tester

Ce lab est fait pour un **environnement isolé et personnel** (machines virtuelles à moi). Ne lance jamais de scan ou d'attaque sur un réseau qui ne t'appartient pas.

---

*Réalisé par [Ndeye Sokhna NDAO](https://github.com/ndeyesokhnandao), élève ingénieure en cybersécurité. Une question, une idée d'amélioration ? Ouvre une issue, je réponds volontiers.* 😊
