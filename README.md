<p align="center"><img src="assets/logo.png" alt="Logo Hide & Keep" width="128"></p>

# Hide & Keep — Gestionnaire de mots de passe chiffrés

**Hide & Keep** est un gestionnaire local de mots de passe chiffrés, avec interface
graphique Tkinter. Le mot de passe maître n'est **jamais stocké** (ni en clair, ni
haché) : il sert uniquement à dériver, en mémoire, les clés qui protègent le coffre.

Le projet répond au sujet 1 (« Gestionnaire de mots de passe chiffrés ») et utilise
uniquement les technologies demandées : `cryptography`, `hashlib` (via HKDF/HMAC de
`cryptography` et SHA-256 pour l'empreinte du presse-papiers), `secrets`, `sqlite3`
et `tkinter`.

---

## Sommaire

- [Fonctionnalités](#fonctionnalités)
- [Sécurité et architecture](#sécurité-et-architecture)
- [Installation](#installation)
- [Lancement](#lancement)
- [Tests](#tests)
- [Structure du dépôt](#structure-du-dépôt)
- [Format du coffre (schéma SQLite)](#format-du-coffre-schéma-sqlite)
- [Limites connues et bonnes pratiques](#limites-connues-et-bonnes-pratiques)

---

## Fonctionnalités

- **Coffre local chiffré** : toutes les entrées (titre, identifiant, mot de passe,
  URL, notes) sont chiffrées avec AES-256-GCM avant d'être écrites dans une base
  SQLite. Rien n'est enregistré en clair sur le disque.
- **Déverrouillage par mot de passe maître** : celui-ci n'est jamais stocké. Un
  vérificateur chiffré authentifié permet de rejeter un mauvais mot de passe maître.
  Un mot de passe maître de 8 caractères minimum est imposé (les phrases de passe
  longues sont encouragées, avec un indicateur de force estimée).
- **Générateur de mots de passe robustes** : basé sur `secrets`, longueur
  configurable (8 à 128 caractères), sélection des catégories (minuscules,
  majuscules, chiffres, symboles), exclusion facultative des caractères ambigus
  (`0/O`, `1/l/I`…), garantie d'au moins un caractère par catégorie activée, calcul
  de l'entropie et affichage de la force.
- **Copie sécurisée dans le presse-papiers** : le presse-papiers est effacé
  automatiquement après 20 secondes, uniquement s'il contient encore la valeur
  copiée par l'application (comparaison par empreinte SHA-256, pour ne jamais
  écraser un contenu copié entre-temps par l'utilisateur). Le presse-papiers est
  aussi effacé au verrouillage et à la fermeture de l'application.
- **Détection de falsification** : chaque lecture et chaque écriture vérifie un
  HMAC-SHA256 calculé sur l'ensemble des lignes du coffre et des métadonnées. Toute
  modification externe (ligne modifiée, supprimée, insérée, échangée, horodatage
  altéré, fichier corrompu) est détectée et le coffre est verrouillé.
- **Verrouillage automatique** après 5 minutes d'inactivité, en plus du verrouillage
  manuel.
- **Changement du mot de passe maître** : génère un nouveau sel, dérive de nouvelles
  clés et re-chiffre toutes les entrées de façon atomique.
- **Recherche** insensible à la casse sur le titre, l'identifiant, l'URL et le dossier.

## Installation

Prérequis : **Python 3.12** (ou plus récent) avec Tkinter (inclus dans les
installations officielles Windows/macOS ; sous Linux, paquet `python3-tk`).

```powershell
# Depuis la racine du dépôt
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --index-url https://pypi.org/simple -r requirements.txt

# Pour les tests uniquement
.\.venv\Scripts\python.exe -m pip install --index-url https://pypi.org/simple -r requirements-dev.txt
```

> Si votre index pip par défaut fonctionne, `-r requirements.txt` suffit ;
> `--index-url https://pypi.org/simple` est utile lorsque l'index interne demande
> une authentification.

Seule dépendance externe : `cryptography` (>= 42.0). Le reste (`hashlib`, `secrets`,
`sqlite3`, `tkinter`) fait partie de la bibliothèque standard.

---

## Lancement

```powershell
.\.venv\Scripts\python.exe -m src
```

Options :

```powershell
# Choisir l'emplacement du coffre
.\.venv\Scripts\python.exe -m src --vault "D:\secrets\mon-coffre.db"

# Afficher l'aide
.\.venv\Scripts\python.exe -m src --help
```

Par défaut, le coffre est créé dans `%USERPROFILE%\.hide_and_keep\vault.db`
(`~/.hide_and_keep/vault.db`). La variable d'environnement `HIDE_AND_KEEP_VAULT`
permet aussi de surcharger ce chemin.

### Utilisation

1. **Premier lancement** : choisissez un mot de passe maître (8 caractères minimum,
   phrase de passe recommandée) et confirmez-le. Le coffre est créé et déverrouillé.
2. **Ajouter une entrée** : renseignez titre et mot de passe (obligatoires), puis
   identifiant, URL et notes si besoin. Le bouton « Générer un mot de passe » ouvre
   le générateur et insère le résultat dans le formulaire. « Enregistrer » chiffre
   et écrit l'entrée.
3. **Consulter / modifier** : sélectionnez une entrée dans la liste ; le formulaire
   se remplit. « Mettre à jour » enregistre les changements.
4. **Copier** : « Copier le mot de passe » (ou « Copier » à côté de l'identifiant)
   place la valeur dans le presse-papiers ; elle est effacée automatiquement après
   20 secondes.
5. **Supprimer** : bouton « Supprimer », avec confirmation.
6. **Verrouiller** : bouton « Verrouiller », fermeture de la fenêtre, ou
   automatiquement après 5 minutes d'inactivité.
7. **Changer le mot de passe maître** : menu « Outils » ; saisissez le mot de passe
   actuel puis le nouveau deux fois. Le coffre est re-chiffré avec un nouveau sel et
   de nouvelles clés.
8. **Double authentification** : sur le site, ouvrez les paramètres de sécurité et
   activez la validation en deux étapes par **application d'authentification**
   (« Authenticator app », TOTP). Le site affiche un QR code : cliquez sur le lien
   du type « Vous ne pouvez pas scanner ? » / « Saisir la clé manuellement » pour
   obtenir la **clé secrète** (lettres A-Z et chiffres 2-7, par ex.
   `JBSW Y3DP EHPK 3PXP`). Collez-la dans le champ « Clé 2FA », enregistrez, puis
   saisissez sur le site le code à 6 chiffres affiché pour confirmer l'activation.
   Une URI `otpauth://totp/...` (contenu du QR code) est aussi acceptée. Conservez
   les **codes de secours** fournis par le site, par exemple dans les notes.
9. **Audit de sécurité** : bouton dans la barre supérieure. Cliquez sur une carte
   (Faibles, Réutilisés, Anciens, Sans 2FA) pour filtrer, double-cliquez sur une
   ligne pour ouvrir l'entrée.
10. **Sauvegarde / import** : menu « Outils » → exporter une sauvegarde chiffrée,
    importer une sauvegarde, ou importer un fichier CSV exporté depuis un autre
    gestionnaire.

---

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest
```

La suite couvre :

- `tests/test_crypto.py` : dérivation scrypt/HKDF, chiffrement/déchiffrement GCM,
  AAD, HMAC d'index, nonces/sels aléatoires, rejet des altérations ;
- `tests/test_password_generator.py` : longueur, catégories de caractères,
  caractères ambigus, unicité, entropie et libellés de force, options invalides ;
- `tests/test_vault.py` : création/déverrouillage/verrouillage, CRUD, recherche,
  persistance, absence de secrets en clair dans le fichier SQLite, détection de
  toutes les formes de falsification, changement de mot de passe maître ;
- `tests/test_clipboard.py` : copie, effacement automatique, non-écrasement du
  contenu utilisateur, annulation ;
- `tests/test_gui.py` : parcours complets de l'interface (création, ajout,
  modification, recherche, suppression, verrouillage, mauvais mot de passe,
  détection de base falsifiée, générateur, changement de mot de passe maître) ;
- `tests/test_totp.py` : vecteurs officiels RFC 4226 / RFC 6238, analyse des clés
  base32 et des URI `otpauth://`, rejet des valeurs invalides ;
- `tests/test_features.py` : dossiers, favoris, historique borné, import avec
  doublons, compatibilité des anciennes entrées, audit, sauvegardes chiffrées
  (aller-retour, mauvais mot de passe, altération), formats CSV, logo PNG ;
- `tests/test_breach.py` : k-anonymat (seul le préfixe de 5 caractères est envoyé),
  analyse des réponses, mutualisation des requêtes, intégration à l'audit ;
- `tests/test_ui_kit.py` : moteur de rendu (anticrénelage, dégradés, ombres) et
  comportement des composants (boutons, champs, interrupteurs, puces, liste) ;
- `tests/test_gui_features.py` : filtres, favoris, indicateur de force, code 2FA,
  historique, audit, export/import et CSV via l'interface, ouverture d'URL sécurisée.

Les tests GUI et presse-papiers nécessitent un affichage (sous Linux sans écran,
utiliser `xvfb-run`) et sont ignorés automatiquement si Tkinter est indisponible.

---

## Structure du dépôt

```text
Hide & Keep/
├── README.md
├── requirements.txt          # cryptography>=42.0
├── requirements-dev.txt      # -r requirements.txt + pytest>=8.0
├── pytest.ini
├── assets/
│   └── logo.png              # logo 256 px (généré par python -m src.logo)
├── src/
│   ├── __init__.py
│   ├── __main__.py           # point d'entrée : python -m src [--vault CHEMIN]
│   ├── crypto.py             # scrypt, HKDF, AES-256-GCM, HMAC d'index, aléa
│   ├── vault.py              # logique du coffre SQLite, CRUD, import, anti-falsification
│   ├── password_generator.py # générateur (secrets) et estimation d'entropie
│   ├── clipboard.py          # copie sécurisée avec effacement automatique
│   ├── totp.py               # codes 2FA TOTP/HOTP (RFC 6238 / 4226)
│   ├── audit.py              # audit de sécurité et score
│   ├── backup.py             # sauvegardes chiffrées .hkbak et import CSV
│   ├── breach.py             # vérification des fuites (Have I Been Pwned, k-anonymat)
│   ├── logo.py               # logo vectoriel rastérisé en PNG (bibliothèque standard)
│   ├── ui/
│   │   ├── palette.py        # palette « forêt » et typographie
│   │   ├── paint.py          # dégradés, coins arrondis anticrénelés, ombres douces
│   │   └── widgets.py        # scène, cartes, boutons, champs, interrupteurs, listes
│   ├── dialogs.py            # générateur, mot de passe maître, audit, historique…
│   └── gui.py                # fenêtre principale (écrans, auto-lock)
└── tests/
    ├── conftest.py
    ├── test_crypto.py
    ├── test_password_generator.py
    ├── test_vault.py
    ├── test_clipboard.py
    ├── test_gui.py
    ├── test_totp.py
    ├── test_features.py
    ├── test_gui_features.py
    ├── test_breach.py
    └── test_ui_kit.py
```

---

## Format du coffre (schéma SQLite)

```sql
CREATE TABLE meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE entries (
    id TEXT PRIMARY KEY,        -- identifiant aléatoire (32 caractères hexadécimaux)
    nonce BLOB NOT NULL,        -- nonce AES-GCM de 12 octets
    ciphertext BLOB NOT NULL,   -- JSON chiffré + tag GCM (16 octets)
    created_at TEXT NOT NULL,   -- horodatage UTC ISO 8601
    updated_at TEXT NOT NULL
);
```

Clés de `meta` : `format_version`, `kdf` (`scrypt`), `kdf_salt`, `kdf_n`,
`kdf_r`, `kdf_p`, `verifier_nonce`, `verifier_ciphertext`, `index_mac`.

Contenu chiffré d'une entrée (JSON, avant AES-256-GCM) : `title`, `username`,
`password`, `url`, `notes`, `folder`, `favorite`, `totp`, `password_history`
(liste de `{password, changed_at}`). Les entrées créées par une version antérieure
(5 premiers champs seulement) restent lisibles : les champs manquants prennent leur
valeur par défaut.

La base ne contient **aucune** donnée en clair : ni mot de passe maître, ni titre,
ni identifiant de compte, ni URL, ni note, ni dossier, ni clé 2FA.

---

## Limites connues et bonnes pratiques

- **Pas de récupération** : le mot de passe maître n'étant pas stocké, l'oublier
  signifie perdre définitivement l'accès aux entrées.
- **Sécurité locale** : le chiffrement protège le fichier au repos. Si votre session
  est compromise pendant que le coffre est déverrouillé (maliciel, keylogger), les
  secrets en mémoire peuvent être exposés. Verrouillez le coffre dès que vous vous
  éloignez (le verrouillage automatique après 5 minutes aide).
- **Pas de synchronisation ni de sauvegarde automatique** : copiez le fichier
  `vault.db` lorsque le coffre est verrouillé pour sauvegarder l'ensemble des
  entrées ; la copie reste chiffrée.
- **2FA dans le même coffre** : stocker la clé TOTP avec le mot de passe est pratique
  (comme dans Keeper), mais réunit les deux facteurs au même endroit. Pour les comptes
  les plus sensibles, préférez une application d'authentification séparée.
- **Fuites** : la vérification Have I Been Pwned couvre les mots de passe apparus dans
  des fuites publiques ; elle nécessite Internet (un proxy d'entreprise peut la
  bloquer) et ne dit rien des fuites non publiées. L'audit local reste disponible
  hors ligne.
- **Fichiers CSV** : un export CSV d'un autre gestionnaire contient vos mots de passe
  en clair ; supprimez-le après l'import (l'application le propose).
- **Tkinter** : l'interface est mono-utilisateur et non conçue pour un accès
  concurrent au fichier. Ne partagez pas un même coffre entre plusieurs instances
  simultanées sans précaution (la détection de falsification signalera les
  modifications externes).
- **Windows** : Tkinter ne garantit pas l'effacement physique du presse-papiers au
  niveau de l'historique du système d'exploitation (fonctionnalité « historique du
  presse-papiers » de Windows 10/11 à désactiver si nécessaire). L'effacement
  automatique dans l'application reste actif.
