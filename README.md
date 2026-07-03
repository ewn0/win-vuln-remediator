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

## Utiliser les scripts générés

### Scripts WinRM (`.ps1`)

À exécuter depuis un **poste d'administration** avec droits Domain Admin.  
WinRM doit être activé sur les machines cibles.

```powershell
# Activer WinRM sur les cibles (si pas déjà fait, via GPO ou manuellement)
Enable-PSRemoting -Force

# Lancer le script généré
.\winrm\remediation_printnightmare.ps1
```

Le script se connecte à chaque machine de la liste via `Invoke-Command` et applique le correctif.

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
# Severite      : Critical
# Cibles        : 3 machine(s)

$Cibles = @(
    "PC-COMPTA01",
    "PC-RH02",
    "PC-DEV03"
)

$ScriptBlock = {
    Stop-Service -Name Spooler -Force -ErrorAction SilentlyContinue
    Set-Service  -Name Spooler -StartupType Disabled
    Write-Host "[OK] Service Spooler desactive sur $env:COMPUTERNAME" -ForegroundColor Green
}

Invoke-Command -ComputerName $Cibles -ScriptBlock $ScriptBlock -ErrorAction Continue
```

---

## Licence

MIT — voir [LICENSE](LICENSE)
