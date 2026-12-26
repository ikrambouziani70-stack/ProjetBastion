# Bastion

Pare-feu local, filtrage DLP et journal d’audit SHA-256 chaîné pour assistants IA — **Vanilla HTML/CSS/JS + Python/SQLite**, zéro framework lourd et zéro télémétrie externe.

> [Français](#français) · [English](#english)

---

## Français

### Présentation

**Bastion** est un poste de contrôle local (*Mission Control*) conçu pour superviser, filtrer et tracer les actions des assistants d’intelligence artificielle avant toute exécution réelle.

- **Stack légère** : interface en HTML/CSS/JavaScript natifs (sans React ni Tailwind) et serveur HTTP local en Python (`server.py`, bibliothèque standard uniquement) adossé à SQLite.
- **Souveraineté locale** : toutes les règles, décisions humaines, approbations et empreintes SHA-256 restent stockées sur disque dans `bastion.db`.
- **Langues & accessibilité** : support FR / EN / AR (RTL natif) / PT, contraste WCAG AA+ et navigation clavier.

### Aperçu

| Console Mission Control (FR — blocage IBAN) | Mode arabe natif (AR — RTL) |
| :---: | :---: |
| ![Bastion console FR](docs/screenshots/bastion-fr.png) | ![Bastion console AR RTL](docs/screenshots/bastion-ar.png) |

### Fonctionnalités clés

- **Filtrage DLP & anti-injection** : détection et masquage en transit des IBAN (ISO 13616 mod-97), cartes bancaires (validation de Luhn sans faux positif), clés API (`sk-`, `ghp_`, `github_pat_`, `AIza`, `AKIA`, `ASIA`, `xox`, `glpat`), jetons `Bearer`, mots de passe, séquences d’injection de prompt (FR/EN/PT/AR) et caractères invisibles/bidirectionnels.
- **Journal d’audit immuable SHA-256** : chaînage cryptographique depuis un hash genèse et recalcul réel à la demande exposé dans `/api/state` et `/api/audit/verify`.
- **Export sécurisé JSON / CSV** : `GET /api/audit/export?format=json|csv` protégé par session authentifiée et neutralisation systématique de l’injection de formules CSV (CWE-1236, préfixage par `'`).
- **Coupe-circuit global `!STOP`** : verrouillage immédiat de tous les assistants, déverrouillage uniquement par code PIN local.
- **Durcissement serveur (v1.1)** :
  - Hachage des mots de passe et du PIN salé via `hashlib.pbkdf2_hmac` (SHA-256, 120 000 itérations) et comparaison à temps constant (`hmac.compare_digest`).
  - Anti brute-force en mémoire sur `/api/auth/login` et `/api/reactivate` (limite par IP/utilisateur + HTTP `429` avec `Retry-After`).
  - Cookies de session `HttpOnly`, `SameSite=Lax` (et `Secure` conditionnel si HTTPS / `BASTION_HTTPS=1`).
  - Protection CSRF par validation stricte `Origin` / `Referer` contre `Host` sur `POST`, `PUT`, `PATCH` et `DELETE`.
  - En-têtes HTTP défensifs sur toutes les réponses (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, `COOP`, `CORP`, `CSP` sur le HTML).
  - Liste blanche statique stricte : HTTP `403` sur `bastion.db`, `server.py`, fichiers `.py`/`.db`/cachés et HTTP `404` (`404.html`) sur les routes inconnues.
  - Service Worker `sw.js` avec cache `bastion-v3` (actifs statiques uniquement, exclusion de `/api/`).

### Lancement local

```powershell
python server.py
```

Ouvrez ensuite `http://127.0.0.1:8000` dans votre navigateur.

### Mode production (`BASTION_DEMO_MODE=0`)

Par défaut, `BASTION_DEMO_MODE=1` active le mode local de démonstration (comptes de démo locaux définis dans `server.py`, PIN local et outils de simulation d’altération).

Pour un déploiement durci hors démonstration :

```powershell
$env:BASTION_DEMO_MODE = "0"
$env:BASTION_ADMIN_EMAIL = "admin@votre-domaine.local"
$env:BASTION_ADMIN_PASSWORD = "<mot-de-passe-long-unique>"
$env:BASTION_STOP_PIN = "<pin-unique>"
$env:BASTION_HTTPS = "1" # si servi derrière un proxy TLS
python server.py
```

Avec `BASTION_DEMO_MODE=0`, les routes `/api/audit/tamper` et `/api/demo/reset` renvoient HTTP `403`, aucun identifiant par défaut n’est créé sur une base vierge, et le démarrage échoue si les variables d’environnement requises manquent.

> **Avertissement sécurité** : les identifiants et le code PIN de démonstration présents en mode `BASTION_DEMO_MODE=1` sont **strictement réservés à un usage local**. Ne publiez jamais `bastion.db`, `.env` ni vos exports locaux d’audit.

---

## English

### Overview

**Bastion** is a local *Mission Control* firewall and auditing console designed to supervise, filter, and record AI assistant actions before execution.

- **Lightweight stack**: pure Vanilla HTML/CSS/JS (no React, no Tailwind) with a zero-dependency Python HTTP server (`server.py`) backed by SQLite.
- **Local sovereignty**: policies, human approvals, action logs, and SHA-256 hash chains stay strictly on disk inside `bastion.db`.
- **i18n & accessibility**: FR / EN / AR (native RTL) / PT support, WCAG AA+ contrast, and keyboard navigation.

### Screenshots

| Mission Control Console (FR — IBAN DLP block) | Native Arabic layout (AR — RTL) |
| :---: | :---: |
| ![Bastion console FR](docs/screenshots/bastion-fr.png) | ![Bastion console AR RTL](docs/screenshots/bastion-ar.png) |

### Key features

- **DLP & prompt-injection filtering**: real-time detection and masking of IBANs (ISO 13616 mod-97), payment cards (Luhn validation), API keys (`sk-`, `ghp_`, `github_pat_`, `AIza`, `AKIA`, `ASIA`, `xox`, `glpat`), `Bearer` tokens, passwords, prompt injections (FR/EN/PT/AR), and invisible/bidi characters.
- **Immutable SHA-256 audit chain**: chained from a genesis hash with on-demand full recalculation exposed in `/api/state` and `/api/audit/verify`.
- **Safe JSON / CSV export**: authenticated `GET /api/audit/export?format=json|csv` endpoint with CSV formula-injection neutralization (CWE-1236, leading `'` prefix).
- **Global `!STOP` kill switch**: freezes all connected assistants until unlocked with the local PIN.
- **Server hardening (v1.1)**:
  - Salted `hashlib.pbkdf2_hmac` password & PIN hashing (SHA-256, 120k iterations) verified with `hmac.compare_digest`.
  - In-memory anti brute-force throttling on `/api/auth/login` and `/api/reactivate` (per IP/account + HTTP `429` with `Retry-After`).
  - Hardened session cookies (`HttpOnly`, `SameSite=Lax`, conditional `Secure` behind HTTPS / `BASTION_HTTPS=1`).
  - Strict CSRF validation using `Origin` / `Referer` vs `Host` on `POST`, `PUT`, `PATCH`, and `DELETE`.
  - HTTP security headers on every response (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, `COOP`, `CORP`, and HTML `CSP`).
  - Strict static allowlist: HTTP `403` for `bastion.db`, `server.py`, `.py`/`.db`/dotfiles and HTTP `404` (`404.html`) for unknown routes.
  - Service Worker `sw.js` pinned to cache `bastion-v3` (static assets only, `/api/` excluded).

### Run locally

```powershell
python server.py
```

Open `http://127.0.0.1:8000` in your browser.

### Hardened mode (`BASTION_DEMO_MODE=0`)

By default, `BASTION_DEMO_MODE=1` enables local demo mode (local demo accounts seeded by `server.py`, local PIN, and tamper-simulation controls).

For non-demo environments:

```powershell
$env:BASTION_DEMO_MODE = "0"
$env:BASTION_ADMIN_EMAIL = "admin@your-domain.local"
$env:BASTION_ADMIN_PASSWORD = "<strong-unique-password>"
$env:BASTION_STOP_PIN = "<unique-pin>"
$env:BASTION_HTTPS = "1" # when behind a TLS proxy
python server.py
```

When `BASTION_DEMO_MODE=0`, `/api/audit/tamper` and `/api/demo/reset` return HTTP `403`, no default credentials are seeded on an empty database, and startup aborts unless the required environment variables are set.

> **Security notice**: demo credentials and the default PIN under `BASTION_DEMO_MODE=1` are **strictly for local testing**. Never commit `bastion.db`, `.env` files, or local audit exports.
