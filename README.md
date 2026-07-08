# Win-Vuln-Remediator

Outil Blue Team de remédiation automatique des vulnérabilités Windows On-Premise.  
Parse un export CSV/XLSX de SIEM, regroupe les machines par vulnérabilité, et génère des **scripts PowerShell WinRM** prêts à l'emploi ou des **recommandations GPO** structurées.

---

## Interfaces disponibles

| Interface | Fichier | Usage |
|---|---|---|
| **Web UI** | `web_ui.html` | Glisser-déposer, résultats visuels, téléchargement ZIP |
| **CLI** | `win_vuln_remediator.py` | Intégration pipeline / automatisation |

---

## Web UI

Ouvrir `web_ui.html` dans un navigateur (Chrome/Edge recommandé).  
Aucune installation, aucune dépendance — tout fonctionne en local.

```
Export SIEM (CSV ou XLSX)
        │
        ▼  glisser-déposer
   ┌────────────┐
   │  Web UI    │  → stats, cards par vulnérabilité, payload PowerShell
   └────────────┘
        │
        ▼  "Télécharger .zip"
   remediations_YYYYMMDD.zip
        ├── winrm/remediation_<vuln>.ps1   (un fichier par vulnérabilité WinRM)
        ├── gpo/gpo_recommendations.txt    (toutes les actions GPO)
        └── rapport_synthese.txt           (récapitulatif complet)
```

---

## CLI Python

```bash
# Fichier CSV par défaut (vulnerabilities.csv dans le répertoire courant)
python win_vuln_remediator.py

# Chemin explicite
python win_vuln_remediator.py /chemin/vers/export_siem.csv

# Options
python win_vuln_remediator.py export.csv --output ./scripts --min-severity high
python win_vuln_remediator.py --list-kb          # lister les entrées KB
python win_vuln_remediator.py export.csv --dry-run  # simulation sans écriture
```

Les scripts `.ps1` sont générés dans `output_remediations/` (ou `--output`).

**Prérequis CLI** : Python 3.9+, aucune dépendance externe.

---

## Déployer une remédiation (guide pas-à-pas)

La Web UI intègre un guide de déploiement directement dans l'interface — aucun outil supplémentaire à installer.

1. Une fois le fichier SIEM traité, un bandeau **« Avant de déployer un script WinRM »** rappelle les 3 prérequis (droits admin, WinRM activé sur les cibles, PowerShell lancé en administrateur).
2. Ouvrir une carte de vulnérabilité de type `WINRM` : elle affiche le script complet, prêt à l'emploi, avec un bouton **Copier**.
3. Coller le script dans une fenêtre **PowerShell ouverte en administrateur** sur le poste de gestion, et appuyer sur Entrée.

Le script généré n'exécute rien à l'aveugle — il suit toujours 3 étapes automatiques :

1. **Vérification** — teste la connectivité WinRM (`Test-WSMan`) sur chaque machine ciblée et écarte celles qui sont injoignables.
2. **Confirmation** — affiche la liste des machines réellement joignables et attend que l'opérateur tape `OUI` avant d'agir.
3. **Exécution + journal** — applique le correctif machine par machine, affiche un tableau récapitulatif OK / ÉCHEC, et écrit un fichier de log (`deploiement_<vuln>_<horodatage>.log`) dans le dossier courant.

Les recommandations **GPO** (type `GPO`) ne sont pas automatisables à distance : la carte affiche la marche à suivre (chemin GPO ou clé de registre) avec son propre bouton **Copier**, à appliquer manuellement via `gpedit.msc` / GPMC / SCCM / Intune.

### Scripts WinRM générés (CLI ou ZIP téléchargé)

Le CLI Python et le bouton « Télécharger .zip » produisent les mêmes scripts `.ps1` auto-suffisants (vérification + confirmation + journal inclus) :

```powershell
.\winrm\remediation_printnightmare.ps1
```

### Recommandations GPO (`.txt`)

Fichier texte à appliquer **manuellement** via :
- `gpedit.msc` / GPMC (Group Policy Management Console)
- Modification directe du registre (`regedit`, `reg add`, `Set-ItemProperty`)
- Déploiement SCCM / Intune

---

## Format d'entrée

La Web UI et le CLI acceptent les mêmes formats. La détection des colonnes est automatique (insensible à la casse, multi-SIEM).

**Formats** : CSV (délimiteur `;`, `,` ou `Tab`) · XLSX · UTF-8 / UTF-8 BOM / cp1252

**Colonnes reconnues** (noms exacts ou synonymes) :

| Champ logique | Exemples de noms de colonne acceptés | Obligatoire |
|---|---|---|
| Machine cible | `agent_name`, `hostname`, `host`, `computer`, `asset name`, `dns name`, `netbios` | **oui** |
| Titre vulnérabilité | `title`, `vulnerability`, `plugin name`, `name`, `software`, `application` | **oui** |
| CVE | `external_references`, `cve`, `cve id`, `references` | non |
| Sévérité | `severity`, `risk`, `cvss`, `cvss score`, `criticite` | non |
| Description | `description`, `synopsis`, `details` | non |
| Entreprise | `company_name`, `tenant`, `org` | non |

**Sévérité** : valeurs texte (`Critical`/`High`/`Medium`/`Low`), scores CVSS numériques (0–10), ou échelle Qualys (1–5).

---

## Base de connaissance (102 entrées)

Le matching s'effectue en trois passes sur le champ `title` :
1. Recherche de la clé KB dans le titre (insensible à la casse, word-boundary)
2. Si pas de match, recherche dans `titre + CVE`
3. Si le titre est un CVE ID pur (ex: `CVE-2024-12345`), recherche dans la colonne `description`

### Catégories couvertes

| Catégorie | Entrées | Type |
|---|---|---|
| Vulnérabilités critiques Windows | PrintNightmare, Log4Shell, ProxyLogon, BlueKeep, ZeroLogon, EternalBlue, PetitPotam… | winrm / gpo |
| Protocoles non sécurisés | SMBv1, NTLMv1, LLMNR, WDigest | gpo |
| Navigateurs | Chrome, Firefox, Edge, Thunderbird | winrm |
| Applications bureautiques | Adobe Acrobat, LibreOffice, Microsoft Office | winrm / gpo |
| Outils IT | Git, Node.js, Python, curl, WinSCP, FileZilla, PuTTY, Wireshark | winrm |
| Messagerie & collaboration | Teams, Zoom, Slack, Skype, Webex | winrm |
| Utilitaires | WinRAR, 7-Zip, VLC, Notepad++, KeePass, AnyDesk, TeamViewer | winrm |
| Constructeur / OEM | Dell Command Update, SupportAssist | winrm |
| Infrastructure | VMware, Citrix, Apache, PostgreSQL, Veeam, OpenSSL | gpo |
| Windows Update (générique) | Windows, .NET, Active Directory, Hyper-V, DHCP, RDP… | gpo |

### Ajouter une entrée (CLI / Python)

```python
KNOWLEDGE_BASE["NomCle"] = {
    "type": "winrm",   # ou "gpo"
    "payload": """\
    # Votre bloc PowerShell ici (indenté de 4 espaces)
    Set-ItemProperty -Path "HKLM:\\..." -Name "..." -Value 0
    Write-Host "[OK] Remedie sur $env:COMPUTERNAME" -ForegroundColor Green""",
}
```

---

## Exemple de livrable WinRM

```powershell
# Win-Vuln-Remediator -- Script genere automatiquement
# Vulnerabilite : PrintNightmare - Spooler Service Enabled
# CVE           : CVE-2021-34527
# Cibles        : 3 machine(s)

$Cibles = @(
    "PC-COMPTA01",
    "PC-RH02",
    "PC-DEV03"
)

# --- Étape 1/3 : vérification de la connectivité WinRM --------------------
$Joignables = @()
foreach ($m in $Cibles) {
    if (Test-WSMan -ComputerName $m -ErrorAction SilentlyContinue) { $Joignables += $m }
    else { Write-Warning "[HORS LIGNE] $m injoignable via WinRM — ignoré." }
}
if ($Joignables.Count -eq 0) { Write-Host "Aucune machine joignable — arrêt." -ForegroundColor Red; exit 1 }

# --- Étape 2/3 : confirmation ----------------------------------------------
Write-Host "Cibles : $($Joignables -join ', ')" -ForegroundColor Yellow
$Confirmation = Read-Host "Taper OUI pour lancer la remédiation sur $($Joignables.Count) machine(s)"
if ($Confirmation -ne 'OUI') { Write-Host "Annulé." -ForegroundColor Red; exit 0 }

# --- Étape 3/3 : exécution + journal ----------------------------------------
$ScriptBlock = {
    Stop-Service -Name Spooler -Force -ErrorAction SilentlyContinue
    Set-Service  -Name Spooler -StartupType Disabled
    Write-Host "[OK] Service Spooler désactivé sur $env:COMPUTERNAME" -ForegroundColor Green
}

$Resultats = foreach ($m in $Joignables) {
    try {
        Invoke-Command -ComputerName $m -ScriptBlock $ScriptBlock -ErrorAction Stop
        [PSCustomObject]@{ Machine = $m; Statut = 'OK' }
    } catch {
        [PSCustomObject]@{ Machine = $m; Statut = 'ÉCHEC' }
    }
}
$Resultats | Format-Table -AutoSize
```

---

## Licence

MIT — voir [LICENSE](LICENSE)
