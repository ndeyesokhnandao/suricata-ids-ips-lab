# Guide pas à pas

Adresses IP du lab (réseau privé de machines virtuelles). Adapte-les si tu refais le lab chez toi.

| Rôle | Machine | IP |
|---|---|---|
| Cible + Suricata | Ubuntu Server (VirtualBox) | `10.152.75.19` |
| Attaquant | Kali Linux (VirtualBox) | `10.152.65.73` |

## 1. Installer Suricata

```bash
sudo apt update && sudo apt upgrade -y
sudo apt install suricata jq -y
sudo suricata-update
sudo suricata-update enable-source et/open
sudo suricata-update
```

`suricata-update` télécharge les règles **ET/Open** (plus de 50 000 signatures gratuites).

## 2. Configurer `/etc/suricata/suricata.yaml`

- `HOME_NET` : le réseau à protéger, par exemple `[10.152.75.0/19]`
- `interface` : l'interface à écouter, par exemple `enp0s3`

## 3. Ajouter les règles personnalisées

Copie `rules/local.rules` dans `/var/lib/suricata/rules/local.rules`, puis vérifie que le fichier est bien chargé dans `suricata.yaml` (section `rule-files`).

## 4. Mode IDS (détection seule)

```bash
# Repartir de logs propres
sudo truncate -s 0 /var/log/suricata/eve.json
sudo pkill suricata
sudo rm -f /var/run/suricata.pid
sleep 5

# Lancer Suricata en écoute passive
sudo suricata -c /etc/suricata/suricata.yaml -i enp0s3 -l /var/log/suricata/
```

Suivre les alertes en direct :

```bash
sudo tail -f /var/log/suricata/eve.json | jq -r 'select(.event_type=="alert") | "\(.alert.action) | \(.alert.signature) | \(.src_ip)"'
```

Depuis Kali :

```bash
ping -c 5 10.152.75.19
sudo nmap -A -T4 10.152.75.19
```

Résultat attendu : des alertes avec `allowed`. Le scan va jusqu'au bout, car l'IDS observe sans bloquer.

## 5. Mode IPS (blocage actif, NFQUEUE)

```bash
sudo pkill suricata
sudo rm -f /var/run/suricata.pid
sleep 5
sudo truncate -s 0 /var/log/suricata/eve.json

# -q 0 : mode NFQUEUE (file 0) ; -D : en arrière-plan
sudo suricata -c /etc/suricata/suricata.yaml -q 0 -l /var/log/suricata/ -D
sleep 15
```

Rediriger le trafic vers Suricata avec iptables. Les deux premières règles laissent passer le SSH (port 2222 dans ce lab) pour ne pas se couper soi-même l'accès :

```bash
sudo iptables -F
sudo iptables -I INPUT 1 -p tcp --dport 2222 -j ACCEPT
sudo iptables -I OUTPUT 1 -p tcp --sport 2222 -j ACCEPT
sudo iptables -I INPUT 2 -j NFQUEUE --queue-num 0
sudo iptables -I OUTPUT 2 -j NFQUEUE --queue-num 0
```

Depuis Kali :

```bash
sudo nmap -sS 10.152.75.19
sudo nmap -A -T4 10.152.75.19
ping -c 4 10.152.75.19
```

Résultat attendu : `100% packet loss` côté Kali, et des alertes avec `blocked` côté Ubuntu.

## 6. Analyser les logs

Top 10 des signatures déclenchées :

```bash
sudo cat /var/log/suricata/eve.json | jq -r 'select(.event_type=="alert") | .alert.signature' | sort | uniq -c | sort -rn | head -10
```

20 premières alertes avec horodatage, action et IP source :

```bash
sudo cat /var/log/suricata/eve.json | jq -r 'select(.event_type=="alert") | "\(.timestamp) | \(.alert.action) | \(.alert.signature) | \(.src_ip)"' | head -20
```

## 7. Dashboard Flask

Le script [`dashboard/dashboard.py`](../dashboard/dashboard.py) lit `eve.json` et affiche en direct le mode actif (IDS ou IPS), le nombre d'alertes et les signatures les plus fréquentes. Il tourne sur le port `5000` (http://127.0.0.1:5000) et se rafraîchit toutes les 5 secondes. Il faut `sudo` pour pouvoir lire `eve.json`, et Flask (`pip install flask`).

```bash
sudo python3 dashboard/dashboard.py
```

## Revenir à l'état normal

Après le test IPS, supprime la redirection NFQUEUE, sinon la machine continuera de faire passer tout son trafic par Suricata :

```bash
sudo iptables -F
sudo pkill suricata
```
