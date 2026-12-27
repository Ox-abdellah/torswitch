# TorSwitch v2.2.2

[English](README.md) · [العربية](README.ar.md) · **Français**

[![tests](https://github.com/Ox-abdellah/torswitch/actions/workflows/test.yml/badge.svg)](https://github.com/Ox-abdellah/torswitch/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Platform: Kali / Debian](https://img.shields.io/badge/platform-Kali%20%2F%20Debian-orange.svg)](https://www.kali.org/)

> **Statut : expérimental.** TorSwitch n'a pas encore été testé en intégration sur un véritable système Kali / Debian avec une connexion Tor active. Lisez [Tests et vérification](#tests-et-vérification) et [Limites](#limites-et-risques-connus) avant de vous y fier.
>
> **Les captures d'écran de ce README sont marquées Demo lorsque l'état du système est simulé.** Les vues de démonstration utilisent des valeurs synthétiques et des commandes système simulées (Mock) ; elles ne montrent pas de connexion Tor réelle.

## Qu'est-ce que TorSwitch ?

TorSwitch est un outil en ligne de commande écrit en Python pour Kali Linux et Debian. Il fait passer les connexions TCP et les requêtes DNS du système par Tor à l'aide d'`iptables`, bloque le trafic que TorSwitch ne sait pas router de manière sûre, surveille ses propres règles avec un watchdog à logique *fail-closed*, et restaure la configuration réseau précédente en une commande.

Il est conçu pour les machines de test et les laboratoires où une passerelle Tor transparente est utile, tout en gardant un chemin de récupération explicite et vérifiable.

## Le problème résolu

Activer manuellement un proxy Tor transparent implique plusieurs étapes liées : sauvegarder les règles du pare-feu, configurer `TransPort` et `DNSPort` de Tor, bloquer IPv6 et le trafic non TCP, modifier DNS sans casser la résolution, vérifier que l'IP de sortie est bien une sortie Tor, puis tout annuler si une commande échoue ou si un autre service modifie les règles. Une configuration partielle peut envoyer silencieusement du trafic hors de Tor.

TorSwitch regroupe ces étapes dans quelques commandes et fonctionne en **fail-closed** : les règles du pare-feu sont installées et vérifiées avant le démarrage de Tor, et si elles changent ensuite, le watchdog verrouille le réseau au lieu de le laisser exposé. Si `on` échoue, TorSwitch annule la configuration et indique clairement que la machine **n'est pas protégée**.

## Fonctionnalités de la v2.2.2

- Redirige les connexions TCP et les requêtes DNS du système vers Tor via `iptables`.
- Rejette les autres trafics (UDP, ICMP, IPv6, trafic transféré). Le trafic LAN reste direct, sauf DNS.
- Vérifie les règles chargées dans le pare-feu par rapport aux règles prévues avant de les enregistrer.
- Surveille ses règles toutes les 2 secondes ; en cas de changement, il déclenche un verrouillage d'urgence du réseau.
- Restaure DNS, la configuration Tor et les règles du pare-feu avec `off` ou `recover`.
- Prend en charge le choix du pays de sortie (`on --country de`) et les ponts obfs4 (`on --bridges FILE`).
- Exécute une commande dans un espace de noms réseau isolé dont la seule sortie est Tor SOCKS (`-p COMMAND`).
- Fournit un tableau de bord en direct (`status`), ainsi que `newnym`, `rotate -i`, `leaktest`, `doctor`, et `boot enable` / `boot disable`.
- S'installe depuis les sources avec `sudo python3 torswitch.py install`, ou depuis le paquet Debian construit par `build_deb.sh`.
- Inclut 43 tests unitaires avec des commandes système simulées et un workflow GitHub Actions pour la syntaxe, les tests et la vérification du paquet.

## Fonctionnement (architecture)

1. **Vérifications préalables et sauvegarde.** Vérifie l'utilisateur root, systemd, `tor`, `iptables`, `ip6tables` et l'utilisateur système de Tor. Sauvegarde les règles du pare-feu (si les outils sont disponibles) et les configurations dans `/var/lib/torswitch/` avec des permissions privées.
2. **Configuration de Tor.** Ajoute un bloc géré `## TORSWITCH BEGIN` / `## TORSWITCH END` dans `/etc/tor/torrc` (`TransPort 9040`, `DNSPort 5353`, `ControlPort 9051`). Les réglages en conflit sont désactivés par un marqueur et restaurés par `off`.
3. **Pare-feu.** Avant le redémarrage de Tor, crée uniquement ses propres chaînes `TORSWITCH_*` : NAT redirige TCP et DNS vers Tor ; filter rejette tout le reste ; le trafic transféré est rejeté sauf LAN-vers-LAN ; IPv6 est rejeté. Les règles chargées sont vérifiées via le noyau.
4. **DNS.** Écrit `/etc/resolv.conf` avec `nameserver 127.0.0.1`, après avoir sauvegardé l'ancien fichier ou lien symbolique.
5. **Vérification.** Démarre Tor, attend 100 % du bootstrap, attend des circuits utilisables, puis interroge `check.torproject.org` pour confirmer que l'IP de sortie observée est une IP Tor. Tout échec déclenche un retour arrière.
6. **Watchdog.** Un service systemd vérifie toutes les 2 secondes l'empreinte du pare-feu, DNS et Tor. Si les règles changent, il restaure DNS si nécessaire, redémarre Tor s'il est arrêté, et verrouille le réseau dès que les règles ne sont plus intactes.

Avec `boot enable`, l'unité de démarrage précoce verrouille d'abord le réseau, installe et vérifie les règles, puis retire le verrou. L'unité de connexion au démarrage connecte Tor et lance le watchdog.

### Outils isolés (`-p`)

```bash
sudo torswitch -p nmap -sT -Pn -n -p 80,443 example.com
sudo torswitch -p curl https://check.torproject.org/api/ip
```

`torswitch -p` crée un nouvel espace de noms réseau ne contenant qu'une interface loopback. La commande s'exécute avec l'utilisateur appelant (non privilégié, il ne peut donc pas revenir sur le réseau réel). `proxychains4` envoie ses connexions TCP via un relais local vers le port SOCKS de Tor, avec un identifiant neuf à chaque exécution pour isoler les circuits. Les sockets bruts et UDP n'ont aucune issue et échouent de manière fermée.

TCP uniquement : les scans SYN et UDP ne fonctionnent pas. Les programmes qui ignorent `proxychains` — dont beaucoup d'outils Go — n'ont aucun réseau sauf s'ils sont configurés pour utiliser `socks5://127.0.0.1:9050` à travers le relais de l'espace de noms. La fonctionnalité nécessite `util-linux` (`unshare`) et `proxychains4`.

## Prérequis et compatibilité

- **Système d'exploitation :** Kali Linux ou Debian avec **systemd**.
- **Python :** 3.9 ou plus récent. Le script utilise des modules POSIX uniquement (`fcntl`, `pwd`, `termios`, `tty`) ; ce n'est pas une application Windows/macOS.
- **Outils requis :** `tor`, `iptables` (avec `ip6tables`), `iproute2`, `systemd`, `util-linux`.
- **Outils optionnels :** `proxychains4` pour `-p` ; `obfs4proxy` pour `--bridges`.
- La plupart des paquets requis sont normalement présents sur Kali/Debian. `on`/`install` tentent d'installer les paquets `tor` et `iptables` manquants avec `apt-get`, mais les autres dépendances doivent être disponibles.
- **Non testé dans la v2.2.2 :** Tor réel, matériel ou VM Kali/Debian réel, démarrage et redémarrage systemd, installation du `.deb`, Docker, VPN. Les tables nftables natives ne sont pas inspectées.

## Installation

### Depuis les sources

```bash
git clone https://github.com/Ox-abdellah/torswitch.git
cd torswitch
sudo python3 torswitch.py install
```

`install` vérifie les dépendances et installe la commande dans `/usr/local/bin/torswitch` avec un lien symbolique `/usr/sbin/torswitch` pour que `sudo torswitch` fonctionne avec un `PATH` sécurisé.

**Mise à niveau depuis la v2.0 :** exécutez d'abord `sudo torswitch off` avec l'ancienne version. Une ancienne copie dans `/usr/local/bin` a la priorité sur le `.deb`.

### Paquet Debian

Construisez le paquet depuis les sources actuelles :

```bash
sh build_deb.sh
sudo apt install ./torswitch_2.2.2_all.deb
```

Ou téléchargez l'actif de la release depuis [GitHub Releases](https://github.com/Ox-abdellah/torswitch/releases/tag/v2.2.2) :

```text
https://github.com/Ox-abdellah/torswitch/releases/download/v2.2.2/torswitch_2.2.2_all.deb
```

Métadonnées du paquet : `Package: torswitch`, `Version: 2.2.2`, `Architecture: all`. Dépendances : `python3, tor, iptables, iproute2, systemd, util-linux` ; paquets recommandés : `obfs4proxy, proxychains4`. Le contenu du paquet est `/usr/bin/torswitch` ; son script `prerm` désactive la protection au démarrage, exécute `torswitch recover`, supprime les unités systemd de TorSwitch et recharge systemd lors de la désinstallation.

Le `.deb` est uniquement un actif de GitHub Release et n'est pas suivi dans Git.

> **Note sur le dépôt :** `torswitch_v2.py` est l'ancien script v2.0 conservé pour l'historique. Il n'est ni installé ni testé par la v2.2.2. Utilisez `torswitch.py` pour toute installation actuelle.

## Utilisation

Exécutez les commandes avec `sudo` :

| Commande | Description |
|---|---|
| `sudo torswitch on` | Active le routage Tor |
| `sudo torswitch on --country de` | Choisit le pays de sortie (réduit l'anonymat) |
| `sudo torswitch on --bridges bridges.txt` | Utilise des ponts obfs4, un par ligne |
| `sudo torswitch off` | Restaure le réseau normal |
| `sudo torswitch` / `status` | Ouvre le tableau de bord en direct |
| `sudo torswitch newnym` | Demande de nouveaux circuits (l'IP de sortie peut ne pas changer) |
| `sudo torswitch rotate -i 60` | Demande de nouveaux circuits toutes les N secondes (minimum 10) |
| `sudo torswitch -p COMMAND` | Exécute un outil isolé derrière Tor |
| `sudo torswitch leaktest` | Code de sortie 0 = réussite, 1 = échec, 2 = non concluant |
| `sudo torswitch boot enable` / `disable` | Active ou désactive la protection au démarrage |
| `sudo torswitch doctor` | Lance le contrôle de santé et affiche des pistes de correction |
| `sudo torswitch recover` | Restauration d'urgence |
| `sudo torswitch help` | Affiche l'aide intégrée complète |

Exemples :

```bash
# Activer et consulter l'état
sudo torswitch on
sudo torswitch status

# Restaurer le réseau normal
sudo torswitch off

# Restauration d'urgence si Internet ne fonctionne plus
sudo torswitch recover

# Vérifier l'état de la protection
sudo torswitch leaktest
sudo torswitch doctor

# Demander un nouveau circuit, ou tourner toutes les 60 secondes jusqu'à Ctrl+C
sudo torswitch newnym
sudo torswitch rotate -i 60

# Exécuter un outil TCP dans l'espace de noms isolé
sudo torswitch -p nmap -sT -Pn -n -p 80,443 example.com
sudo torswitch -p curl https://check.torproject.org/api/ip
```

### Touches du tableau de bord

Dans le tableau de bord interactif `status` : `1` change d'identité, `2` ouvre l'aide, `3` lance la restauration (appuyez deux fois pour confirmer), `4` active/désactive la rotation automatique toutes les N secondes, et `0` ou `q` quitte tout en laissant Tor actif.

### Fichiers de ponts (Bridges)

`--bridges` attend un pont obfs4 par ligne, avec ou sans le préfixe `Bridge`. Le format est validé ; les lignes invalides sont rejetées. N'utilisez que des ponts que vous êtes autorisé à utiliser :

```text
obfs4 <IP>:<PORT> <40-CHAR-FINGERPRINT> cert=<BASE64-CERT> iat-mode=0
```

### Codes de sortie de `leaktest`

- `0` : tous les contrôles listés ont réussi.
- `1` : au moins un contrôle a échoué, ou TorSwitch est désactivé.
- `2` : aucun échec détecté, mais au moins un contrôle est non concluant.

## États et avertissements

| État | Signification |
|---|---|
| `OFF` | Aucune règle TorSwitch |
| `CONNECTING` | Règles actives, Tor pas encore prêt |
| `PROTECTED` | Tous les contrôles du programme réussissent |
| `UNMONITORED` | Règles de protection présentes, watchdog arrêté |
| `DEGRADED` | Règles ou DNS différents de l'état attendu |
| `BLOCKED` / `PARTIAL` | Verrouillage d'urgence complet / incomplet |

Avertissements importants :

- **Un échec de `on` signifie que vous n'êtes pas protégé.** Si `on` échoue, TorSwitch annule la configuration pour restaurer le réseau normal et affiche `YOU ARE NOT PROTECTED` ou `Rollback INCOMPLETE`. Exécutez `sudo torswitch recover` si l'annulation est incomplète.
- **`DEGRADED` ou `PARTIAL` nécessite votre attention.** Utilisez `sudo torswitch doctor`, `sudo torswitch status` et `sudo torswitch recover` selon les indications affichées.
- **Une session SSH existante est coupée lorsque Tor est activé** à cause du kill switch. N'activez pas TorSwitch sur un hôte distant sans accès local ou hors bande.
- **N'activez pas `boot` avec Docker si vous ne pouvez pas récupérer localement.** Le démarrage protégé verrouillera probablement le réseau lorsque Docker modifiera les règles du pare-feu.
- **`--country` réduit l'anonymat** en restreignant le pool de sorties. TorSwitch affiche un avertissement lorsqu'il est utilisé.
- **`newnym` et `rotate` peuvent ne pas changer l'IP de sortie.** Un nouveau circuit ne garantit pas un nouveau nœud de sortie.
- **`leaktest` se limite aux contrôles qu'il affiche.** Sa réussite ne prouve pas l'absence de fuite dans d'autres classes de trafic ou applications.

## Tests et vérification

Exécutez la suite de tests unitaires localement :

```bash
python3 -m unittest discover -s tests -v
```

L'état de sécurité déclaré par le projet pour la v2.2.2 est :

| Contrôle | Résultat | Environnement |
|---|---|---|
| Tests unitaires | 43 / 43 réussis | Commandes système simulées (Mocked) |
| UDP direct, DNS du routeur, TCP | Non envoyés directement ; DNS redirigé | Vrai iptables, espace de noms isolé, sans Tor |
| Échec de chaque commande `boot-lock` à tour de rôle (214 exécutions) | 0 paquet sonde fuité | Même environnement ; sonde UDP |
| Isolation `-p` : sockets directs, bruts et de paquets | Tous bloqués | Vrai espace de noms ; Tor et proxychains simulés |

**Non testé :** Tor réel, matériel ou VM Kali/Debian réel, démarrage et redémarrage systemd, installation du `.deb`, Docker, VPN. **Aucun audit de sécurité indépendant.**

Le workflow GitHub Actions s'exécute sur les push et les pull requests. Il valide la syntaxe Python, lance les tests unitaires sur Python 3.9 et 3.12, construit le paquet Debian avec `build_deb.sh`, vérifie ses métadonnées, son contenu et son script `prerm`, puis téléverse le paquet comme artifact du workflow. Consultez l'[onglet Actions](https://github.com/Ox-abdellah/torswitch/actions) pour les résultats réels des exécutions.

> **Les tests automatisés ne constituent pas un audit de sécurité indépendant et ne remplacent pas un test complet sur un système réel avec une connexion Tor active.** Les tests unitaires remplacent les commandes système par des mocks. Les contrôles de pare-feu et d'espace de noms isolé rapportés ci-dessus ont été exécutés séparément, sans Tor. Prenez le statut expérimental au sérieux.

## Limites et risques connus

- Le trafic LAN, sauf DNS, passe directement, hors de Tor.
- Sans `-p`, les outils à sockets de paquets (`masscan`, `zmap`, `nmap --send-eth`) utilisent votre **véritable IP**.
- Root et les processus s'exécutant sous l'utilisateur Tor peuvent contourner la protection.
- Le watchdog réagit aux changements en quelques secondes ; il ne les empêche pas. Il n'inspecte pas les tables nftables natives.
- Les applications peuvent partager des circuits Tor ; leur activité peut donc être corrélée.
- Les règles sont appliquées une par une, pas de manière atomique.
- Avec Docker, le démarrage protégé verrouillera probablement le réseau.
- Si `on` échoue, le réseau normal est restauré : vous n'êtes alors **pas** protégé.
- Masquer votre IP ne masque pas votre identité : connexions, empreintes de navigateur et signatures d'outils vous identifient toujours. Utilisez Tor Browser pour la navigation sensible.
- `-p` isole l'accès réseau de la commande, pas du reste du système. TCP uniquement ; beaucoup d'outils Go ignorent proxychains ; le trafic brut et UDP échoue de manière fermée.
- TorSwitch ne remplace ni un système d'exploitation durci, ni un audit de sécurité indépendant, ni des pratiques de sécurité opérationnelle. Il n'offre ni garantie ni pourcentage de sécurité.

## Désinstallation et restauration du réseau

Restaurez d'abord le réseau et désactivez la protection au démarrage :

```bash
sudo torswitch off
sudo torswitch recover        # à utiliser si off est incomplet ou si Internet est bloqué
sudo torswitch boot disable   # empêche le retour de la protection au prochain démarrage
```

Pour le paquet Debian, la suppression exécute le script `prerm`, qui désactive les unités de démarrage, lance `recover`, supprime les unités systemd de TorSwitch et recharge systemd :

```bash
sudo apt remove torswitch
```

Pour une installation depuis les sources, supprimez la commande et les unités après la restauration :

```bash
sudo rm -f /usr/local/bin/torswitch /usr/sbin/torswitch
sudo rm -f /etc/systemd/system/torswitch-watchdog.service \
  /etc/systemd/system/torswitch-lock.service \
  /etc/systemd/system/torswitch-boot.service
sudo systemctl daemon-reload
```

Nettoyage local facultatif (uniquement après restauration du réseau et si vous n'avez plus besoin des sauvegardes ni du fichier de ponts) :

```bash
sudo rm -rf /var/lib/torswitch /run/torswitch.lock
```

Si la restauration est incomplète, redémarrez ; avec la protection au démarrage activée, exécutez `sudo torswitch boot disable` si nécessaire. `recover` restaure la configuration sauvegardée du pare-feu, de DNS et de Tor, et arrête Tor ; sans sauvegarde DNS, il demande à NetworkManager de réécrire `/etc/resolv.conf` et, en dernier recours, écrit des serveurs DNS publics temporaires avec un avertissement.

## Version et licence

- **Version :** `2.2.2` (`VERSION = "2.2.2"` dans `torswitch.py`).
- **Tag de release :** `v2.2.2`.
- **Paquet Debian :** `torswitch_2.2.2_all.deb` (actif de Release uniquement).
- **Licence :** MIT License, Copyright (c) 2026 Ox-abdellah. Voir [LICENSE](LICENSE) ; le fichier de licence est conservé sans modification.

## Releases et captures d'écran

- **Toutes les releases :** <https://github.com/Ox-abdellah/torswitch/releases>
- **Release v2.2.2 :** <https://github.com/Ox-abdellah/torswitch/releases/tag/v2.2.2>
- **Actif du paquet Debian :** <https://github.com/Ox-abdellah/torswitch/releases/download/v2.2.2/torswitch_2.2.2_all.deb>
- **Archives sources automatiques de GitHub :** `Source code (zip)` et `Source code (tar.gz)` sur la page de la release (par exemple <https://github.com/Ox-abdellah/torswitch/archive/refs/tags/v2.2.2.zip>).

### Captures d'écran

Les captures du tableau de bord et de `doctor` utilisent des **données Demo synthétiques et des commandes système simulées** ; elles ne montrent ni connexion Tor réelle ni modification du réseau de l'hôte. Les captures d'aide montrent une sortie CLI réelle. La capture des tests provient d'une exécution locale réelle sous Windows avec une couche de compatibilité POSIX : les commandes système sont simulées et un test de permissions réservé à POSIX est ignoré sous Windows ; la CI Linux exécute les 43 tests.

#### Tableau de bord en direct — données Demo

![Tableau de bord TorSwitch en mode Demo](docs/screenshots/01-dashboard-demo.png)

#### `torswitch help` — commandes

![Table des commandes de l'aide TorSwitch](docs/screenshots/02-help-commands.png)

#### `torswitch doctor` — contrôles Demo

![Outil TorSwitch doctor en mode Demo](docs/screenshots/03-doctor-demo.png)

#### Exécution des tests unitaires — exécution locale simulée

![Exécution locale des tests unitaires TorSwitch](docs/screenshots/04-tests.png)

#### `torswitch help` — extrait sécurité et notes

![Extrait sécurité et notes de l'aide TorSwitch](docs/screenshots/05-help-safety.png)

## Utilisation légale et responsable

Ne scannez que les systèmes que vous êtes autorisé à tester. TorSwitch est destiné aux systèmes de laboratoire et de test Kali/Debian. Vous êtes responsable du respect des lois et politiques applicables à votre réseau et à vos cibles. MIT License — voir [LICENSE](LICENSE).
