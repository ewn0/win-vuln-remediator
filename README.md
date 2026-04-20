# Win-Vuln-Remediator

Outil Blue Team de remédiation automatique des vulnérabilités Windows On-Premise.  
Parse un export CSV de SIEM, regroupe les machines par vulnérabilité, et génère des **scripts PowerShell WinRM** prêts à l'emploi ou des **recommandations GPO** structurées.

---

## Fonctionnement

```
Export SIEM (CSV)
      │
      ▼
  Parsing & validation des colonnes
      │
      ▼
  Regroupement par vulnérabilité (title)
      │
      ├── type winrm ──► output_remediations/remediation_<nom>.ps1
      │                   (Invoke-Command sur toutes les machines impactées)
      │
      └── type gpo   ──► Alerte console avec clés de registre / chemin GPO
```

---

## Prérequis

- Python **3.9+** (bibliothèque standard uniquement, aucune dépendance externe)
- WinRM activé sur les machines cibles (`Enable-PSRemoting -Force`)
- Droits d'administrateur de domaine pour exécuter les scripts générés

---

## Installation

```bash
git clone https://github.com/<votre-org>/win-vuln-remediator.git
cd win-vuln-remediator
```

Aucune installation supplémentaire requise.

---

## Usage

```bash
# Avec le fichier CSV par défaut (vulnerabilities.csv dans le répertoire courant)
python win_vuln_remediator.py

# Avec un chemin explicite
python win_vuln_remediator.py /chemin/vers/export_siem.csv
```

Les scripts `.ps1` sont générés dans le dossier `output_remediations/`.

---

## Format CSV attendu

Délimiteur : **point-virgule (`;`)**  
Encodage   : **UTF-8** ou **UTF-8 BOM** (compatible exports Excel)

| Colonne | Description | Obligatoire |
|---|---|---|
| `company_name` | Nom de l'entreprise / tenant | non |
| `agent_name` | Hostname de la machine Windows | **oui** |
| `title` | Titre de la vulnérabilité (clé de matching KB) | **oui** |
| `description` | Description longue | non |
| `severity` | Critical / High / Medium / Low | non |
| `detection_time` | Horodatage de la détection | non |
| `external_references` | CVE ou référence externe | **oui** |

Exemple de ligne :
```
ACME;PC-COMPTA01;PrintNightmare - Spooler Service Enabled;Le service Spooler est actif;Critical;2024-01-15T08:32:00;CVE-2021-34527
```

---

## Base de connaissance (Knowledge Base)

La KB est un dictionnaire Python dans `win_vuln_remediator.py` (`KNOWLEDGE_BASE`).  
Le matching se fait par recherche insensible à la casse de la **clé KB dans le champ `title`**.

### Vulnérabilités couvertes

| Clé KB | Type | Action |
|---|---|---|
| `PrintNightmare` | winrm | Arrêt + désactivation du service Spooler |
| `Chrome Outdated` | winrm | `winget upgrade Google.Chrome` silencieux |
| `Log4Shell` | winrm | Détection des fichiers `log4j*.jar` |
| `ProxyLogon` | winrm | Détection Exchange + lien vers le patch |
| `SMBv1` | gpo | Clé registre `LanmanServer\Parameters\SMB1 = 0` |
| `EternalBlue` | gpo | Même action que SMBv1 + KB patch |
| `LLMNR` | gpo | Clé registre `EnableMulticast = 0` |
| `NTLMv1` | gpo | `LmCompatibilityLevel = 5` |
| `WDigest` | gpo | `UseLogonCredential = 0` |

### Ajouter une vulnérabilité

```python
KNOWLEDGE_BASE["NomCle"] = {
    "type": "winrm",   # ou "gpo"
    "payload": """\
    # Votre bloc PowerShell ici (indenté de 4 espaces)
    Set-ItemProperty -Path "HKLM:\\..." -Name "..." -Value 0
    Write-Host "[OK] Remédié sur $env:COMPUTERNAME" -ForegroundColor Green""",
}
```

---

## Livrables générés

### Script PowerShell (type `winrm`)

```powershell
# Win-Vuln-Remediator — Script généré automatiquement
# Vulnérabilité : PrintNightmare - Spooler Service Enabled
# CVE           : CVE-2021-34527
# Cibles        : 3 machine(s)

$Cibles = @(
    "PC-COMPTA01",
    "PC-RH02",
    "PC-DEV03"
)

$ScriptBlock = {
    Stop-Service -Name Spooler -Force -ErrorAction SilentlyContinue
    Set-Service  -Name Spooler -StartupType Disabled
    Write-Host "[OK] Service Spooler désactivé sur $env:COMPUTERNAME"
}

Invoke-Command -ComputerName $Cibles -ScriptBlock $ScriptBlock -ErrorAction Continue
```

### Alerte console (type `gpo`)

```
========================================================================
  [ALERTE GPO] SMBv1 Protocol Enabled
  CVE          : CVE-2017-0144
  Sévérité     : High
  Machines impactées (2) :
    • SRV-FILE01
    • PC-COMPTA01
  Action requise :
    Clé : HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters
    DWORD : SMB1 = 0
========================================================================
```

---

## Configuration

Les constantes en tête de fichier permettent d'adapter le script sans modifier la logique :

| Constante | Valeur par défaut | Rôle |
|---|---|---|
| `OUTPUT_DIR` | `output_remediations` | Dossier de sortie des `.ps1` |
| `CSV_ENCODING` | `utf-8-sig` | Encodage du fichier CSV |
| `CSV_DELIMITER` | `;` | Séparateur de colonnes |

---

## Exemple de test rapide

```bash
python win_vuln_remediator.py vulnerabilities.csv
```

Le fichier `vulnerabilities.csv` fourni dans le dépôt contient 8 entrées couvrant :
- 2 vulnérabilités `winrm` (PrintNightmare, Chrome)
- 2 vulnérabilités `gpo` (SMBv1, LLMNR)
- 1 vulnérabilité non répertoriée (avertissement `[NON RÉPERTORIÉE]`)

---

## Licence

MIT — voir [LICENSE](LICENSE)
