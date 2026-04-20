#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Win-Vuln-Remediator
===================
Outil de remédiation automatique des vulnérabilités Windows (Blue Team).
Parse un export CSV du SIEM, regroupe les machines par vulnérabilité,
et génère soit des scripts PowerShell (WinRM) soit des recommandations GPO.

Format CSV attendu (délimiteur point-virgule) :
    company_name; agent_name; title; description; severity; detection_time; external_references

Usage :
    python win_vuln_remediator.py [chemin_vers_le_csv]
    python win_vuln_remediator.py vulnerabilities.csv

Si aucun argument n'est fourni, le script cherche 'vulnerabilities.csv'
dans le répertoire courant.
"""

from __future__ import annotations

import csv
import os
import sys
import logging
from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Configuration du logger
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="[%(levelname)s] %(message)s"
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Base de connaissance (Knowledge Base)
# Clé    : fragment du titre de vulnérabilité (recherche insensible à la casse)
# Valeur : dict avec 'type' ('winrm' ou 'gpo') et 'payload'
# ---------------------------------------------------------------------------
KNOWLEDGE_BASE: Dict[str, Dict] = {

    # ------------------------------------------------------------------
    # TYPE winrm — blocs PowerShell exécutés via Invoke-Command (WinRM)
    # ------------------------------------------------------------------
    "PrintNightmare": {
        "type": "winrm",
        "payload": """\
    # Remédiation PrintNightmare (CVE-2021-34527)
    # Arrêt et désactivation du service Print Spooler
    Stop-Service -Name Spooler -Force -ErrorAction SilentlyContinue
    Set-Service  -Name Spooler -StartupType Disabled
    Write-Host "[OK] Service Spooler désactivé sur $env:COMPUTERNAME" -ForegroundColor Green""",
    },

    "Chrome Outdated": {
        "type": "winrm",
        "payload": """\
    # Remédiation Google Chrome obsolète
    # Mise à jour silencieuse via winget
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        winget upgrade --id Google.Chrome --silent `
            --accept-source-agreements --accept-package-agreements
        Write-Host "[OK] Chrome mis à jour sur $env:COMPUTERNAME" -ForegroundColor Green
    } else {
        Write-Warning "[WARN] winget non disponible sur $env:COMPUTERNAME — mise à jour manuelle requise."
    }""",
    },

    "Log4Shell": {
        "type": "winrm",
        "payload": """\
    # Remédiation Log4Shell (CVE-2021-44228)
    # Détection des bibliothèques Log4j vulnérables
    $log4jFiles = Get-ChildItem -Path C:\\ -Recurse -Include "log4j*.jar" `
                    -ErrorAction SilentlyContinue
    if ($log4jFiles) {
        Write-Warning "[WARN] Fichiers Log4j détectés sur $env:COMPUTERNAME :"
        $log4jFiles | Select-Object FullName | Format-List
        Write-Host "ACTION : Mettre à jour vers Log4j >= 2.17.1 ou retirer les fichiers." -ForegroundColor Red
    } else {
        Write-Host "[OK] Aucun fichier Log4j vulnérable détecté sur $env:COMPUTERNAME" -ForegroundColor Green
    }""",
    },

    "ProxyLogon": {
        "type": "winrm",
        "payload": """\
    # Remédiation ProxyLogon (CVE-2021-26855 et al.)
    # Vérification de la version d'Exchange et application des patches
    $exchVersion = (Get-Command exsetup.exe -ErrorAction SilentlyContinue)?.FileVersionInfo.FileVersion
    if ($exchVersion) {
        Write-Warning "[ACTION REQUISE] Exchange détecté (v$exchVersion) sur $env:COMPUTERNAME."
        Write-Host "Appliquer le CU/SU correspondant depuis : https://aka.ms/exchangeupdates" -ForegroundColor Yellow
    } else {
        Write-Host "[OK] Exchange non détecté sur $env:COMPUTERNAME" -ForegroundColor Green
    }""",
    },

    # ------------------------------------------------------------------
    # TYPE gpo — recommandations à appliquer via Stratégie de Groupe AD
    # ------------------------------------------------------------------
    "SMBv1": {
        "type": "gpo",
        "payload": (
            "Désactiver le protocole SMBv1 (EternalBlue / MS17-010) :\n"
            "\n"
            "  [Option A — GPO Modèle d'administration]\n"
            "    Chemin  : Config. Ordinateur > Stratégies > Modèles d'admin.\n"
            "              > MS Security Guide > Configure SMBv1 Server/Client\n"
            "    Valeur  : Disabled\n"
            "\n"
            "  [Option B — Préférences GPO / Clé de registre]\n"
            "    Clé     : HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters\n"
            "    DWORD   : SMB1 = 0\n"
            "    Clé     : HKLM\\SYSTEM\\CurrentControlSet\\Services\\MrxSmb10\n"
            "    DWORD   : Start = 4 (désactivé)\n"
            "\n"
            "  Redémarrage requis pour prise en effet."
        ),
    },

    "EternalBlue": {
        "type": "gpo",
        "payload": (
            "Désactiver SMBv1 (EternalBlue / MS17-010) :\n"
            "  Même action que 'SMBv1' — voir recommandation correspondante.\n"
            "  S'assurer également que le patch KB4012212 (Win7/2008R2)\n"
            "  ou KB4012215 (Win8.1/2012R2) est bien installé."
        ),
    },

    "LLMNR": {
        "type": "gpo",
        "payload": (
            "Désactiver LLMNR (Link-Local Multicast Name Resolution) :\n"
            "\n"
            "  [GPO Modèle d'administration]\n"
            "    Chemin  : Config. Ordinateur > Stratégies > Modèles d'admin.\n"
            "              > Réseau > Client DNS\n"
            "    Paramètre : Désactiver la résolution de noms multidiffusion\n"
            "    Valeur  : Activé (=désactive LLMNR)\n"
            "\n"
            "  [Clé de registre alternative]\n"
            "    Clé     : HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient\n"
            "    DWORD   : EnableMulticast = 0"
        ),
    },

    "NTLMv1": {
        "type": "gpo",
        "payload": (
            "Désactiver NTLMv1 / forcer NTLMv2 :\n"
            "\n"
            "  [GPO Paramètres de sécurité]\n"
            "    Chemin  : Config. Ordinateur > Paramètres Windows >\n"
            "              Paramètres de sécurité > Stratégies locales >\n"
            "              Options de sécurité\n"
            "    Paramètre : Sécurité réseau : niveau d'authentification LAN Manager\n"
            "    Valeur  : Envoyer uniquement les réponses NTLMv2 — Refuser LM et NTLM\n"
            "\n"
            "  [Clé de registre]\n"
            "    Clé     : HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\n"
            "    DWORD   : LmCompatibilityLevel = 5"
        ),
    },

    "WDigest": {
        "type": "gpo",
        "payload": (
            "Désactiver WDigest (empêche le stockage du mot de passe en clair en mémoire) :\n"
            "\n"
            "  [Clé de registre via Préférences GPO]\n"
            "    Clé     : HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest\n"
            "    DWORD   : UseLogonCredential = 0\n"
            "\n"
            "  Redémarrage ou déconnexion/reconnexion requis."
        ),
    },
    # --- Nouvelles règles ajoutées pour le débug ---
    "7-Zip": {
        "type": "winrm",
        "payload": 'winget upgrade --id 7zip.7zip --silent --accept-source-agreements',
    },
    "OpenVPN": {
        "type": "winrm",
        "payload": 'winget upgrade --id OpenVPNTechnologies.OpenVPN --silent --accept-source-agreements',
    },
    "VLC": {
        "type": "winrm",
        "payload": 'winget upgrade --id VideoLAN.VLC --silent --accept-source-agreements',
    },
    "Edge": {
        "type": "winrm",
        "payload": 'winget upgrade --id Microsoft.Edge --silent --accept-source-agreements',
    },
    "Secure Boot": {
        "type": "gpo",
        "payload": "Activer le Secure Boot dans le BIOS/UEFI et vérifier la configuration 'Secure Boot State' dans MSInfo32.",
    },
    "Firefox": {
        "type": "winrm",
        "payload": 'winget upgrade --id Mozilla.Firefox --silent --accept-source-agreements --accept-package-agreements',
    },
    "Thunderbird": {
        "type": "winrm",
        "payload": 'winget upgrade --id Mozilla.Thunderbird --silent --accept-source-agreements --accept-package-agreements',
    },
    "TeamViewer": {
        "type": "winrm",
        "payload": 'winget upgrade --id TeamViewer.TeamViewer --silent --accept-source-agreements --accept-package-agreements',
    },
    "WinRAR": {
        "type": "winrm",
        "payload": 'winget upgrade --id RARLab.WinRAR --silent --accept-source-agreements --accept-package-agreements',
    },
    "LibreOffice": {
        "type": "winrm",
        "payload": 'winget upgrade --id TheDocumentFoundation.LibreOffice --silent --accept-source-agreements --accept-package-agreements',
    },
    "Advanced IP Scanner": {
        "type": "winrm",
        "payload": 'winget upgrade --id Famatech.AdvancedIPScanner --silent --accept-source-agreements --accept-package-agreements',
    },

    # ------------------------------------------------------------------
    # Mises à jour logicielles supplémentaires (winget)
    # ------------------------------------------------------------------
    "Adobe Acrobat": {
        "type": "winrm",
        "payload": 'winget upgrade --id Adobe.Acrobat.Reader.64-bit --silent --accept-source-agreements --accept-package-agreements',
    },
    "Git": {
        "type": "winrm",
        "payload": 'winget upgrade --id Git.Git --silent --accept-source-agreements --accept-package-agreements',
    },
    "Node": {
        "type": "winrm",
        "payload": 'winget upgrade --id OpenJS.NodeJS.LTS --silent --accept-source-agreements --accept-package-agreements',
    },
    "curl": {
        "type": "winrm",
        "payload": 'winget upgrade --id cURL.cURL --silent --accept-source-agreements --accept-package-agreements',
    },
    "Java": {
        "type": "winrm",
        "payload": """\
    # Remédiation Java obsolète — mise à jour vers Eclipse Temurin LTS (OpenJDK)
    # Détecte Oracle JDK et Eclipse Temurin, met à jour les deux si présents
    $javaPackages = @(
        "EclipseAdoptium.Temurin.21.JDK",
        "EclipseAdoptium.Temurin.17.JDK",
        "Oracle.JDK.21",
        "Oracle.JDK.17"
    )
    foreach ($pkg in $javaPackages) {
        $installed = winget list --id $pkg --accept-source-agreements 2>$null
        if ($LASTEXITCODE -eq 0) {
            winget upgrade --id $pkg --silent --accept-source-agreements --accept-package-agreements
            Write-Host "[OK] $pkg mis à jour sur $env:COMPUTERNAME" -ForegroundColor Green
        }
    }""",
    },

    # ------------------------------------------------------------------
    # TYPE gpo — Windows Update (couvre CVEs Kernel, RDP, HTTP.sys, etc.)
    # ------------------------------------------------------------------
    "Windows": {
        "type": "gpo",
        "payload": (
            "Appliquer les mises à jour Windows manquantes via WSUS / Windows Update :\n"
            "\n"
            "  [Option A — Forcer Windows Update via GPO]\n"
            "    Chemin  : Config. Ordinateur > Stratégies > Modèles d'admin.\n"
            "              > Composants Windows > Windows Update\n"
            "    Paramètre : Configurer les mises à jour automatiques\n"
            "    Valeur  : Activé — Option 4 (Télécharger et planifier l'installation)\n"
            "\n"
            "  [Option B — Déclenchement immédiat via WinRM (hors heures ouvrées)]\n"
            "    Invoke-Command -ComputerName $Cibles -ScriptBlock {\n"
            "        Install-Module PSWindowsUpdate -Force -Scope CurrentUser\n"
            "        Get-WindowsUpdate -Install -AcceptAll -AutoReboot\n"
            "    }\n"
            "\n"
            "  ATTENTION : l'option B peut déclencher un redémarrage automatique.\n"
            "  Planifier en dehors des heures de production."
        ),
    },
    ".NET": {
        "type": "gpo",
        "payload": (
            "Appliquer les correctifs .NET via Windows Update :\n"
            "\n"
            "  Les mises à jour .NET Framework et .NET Runtime sont distribuées\n"
            "  via Windows Update / WSUS — aucune action applicative spécifique.\n"
            "\n"
            "  [Vérification de la version installée]\n"
            "    Get-ChildItem 'HKLM:\\SOFTWARE\\Microsoft\\NET Framework Setup\\NDP' -Recurse\n"
            "      | Get-ItemProperty -Name Version -ErrorAction SilentlyContinue\n"
            "\n"
            "  Appliquer la même GPO Windows Update que pour les CVEs Windows Kernel."
        ),
    },
}

# ---------------------------------------------------------------------------
# Constantes
# ---------------------------------------------------------------------------
OUTPUT_DIR = "output_remediations"
CSV_ENCODING = "utf-8-sig"   # Compatible avec les exports Excel (BOM UTF-8)
CSV_DELIMITER = ";"          # Séparateur point-virgule (export SIEM standard)

# Colonnes obligatoires dans le CSV
REQUIRED_COLUMNS = {"agent_name", "title", "external_references"}

# Mapping des colonnes CSV vers les noms internes
COL_COMPANY  = "company_name"
COL_MACHINE  = "agent_name"
COL_TITLE    = "title"
COL_DESC     = "description"
COL_SEVERITY = "severity"
COL_DETECTED = "detection_time"
COL_CVE      = "external_references"


# ---------------------------------------------------------------------------
# Fonctions utilitaires
# ---------------------------------------------------------------------------

def normaliser_nom_fichier(texte: str) -> str:
    """Remplace les caractères non alphanumériques par des underscores."""
    return "".join(c if c.isalnum() else "_" for c in texte).lower()


def trouver_remediation(titre: str, cve: str = "") -> Tuple[Optional[str], Optional[Dict]]:
    """
    Cherche dans la KB la remédiation dont la clé est contenue dans le titre ou le CVE.
    Retourne (clé_kb, remédiation) ou (None, None) si non répertoriée.
    """
    # On cherche dans une chaîne combinée pour plus de flexibilité
    recherche = f"{titre} {cve}".lower()
    for cle, remediation in KNOWLEDGE_BASE.items():
        if cle.lower() in recherche:
            return cle, remediation
    return None, None


# ---------------------------------------------------------------------------
# Classe principale
# ---------------------------------------------------------------------------

class VulnRemediator:
    """
    Orchestrateur de Win-Vuln-Remediator.
    Responsabilités : parsing CSV → regroupement → génération des livrables.
    """

    def __init__(self, chemin_csv: str) -> None:
        self.chemin_csv = chemin_csv
        # Structure : {titre_vuln: {"machines": [...], "cve": str, "severity": str}}
        self.groupes: Dict[str, Dict] = defaultdict(
            lambda: {"machines": [], "cve": "", "severity": "Unknown"}
        )
        self._creer_dossier_output()

    # ------------------------------------------------------------------
    # Initialisation
    # ------------------------------------------------------------------

    def _creer_dossier_output(self) -> None:
        """Crée le dossier de sortie si nécessaire."""
        os.makedirs(OUTPUT_DIR, exist_ok=True)
        logger.info(f"Dossier de sortie : '{OUTPUT_DIR}/'")

    # ------------------------------------------------------------------
    # Parsing CSV
    # ------------------------------------------------------------------

    def parser_csv(self) -> None:
        """Lit le fichier CSV avec gestion d'encodage robuste et fallback sur la description."""
        if not os.path.isfile(self.chemin_csv):
            logger.error(f"Fichier introuvable : '{self.chemin_csv}'")
            sys.exit(1)

        # Liste des encodages à tester (Excel utilise souvent utf-8-sig ou cp1252)
        encodings_to_try = ["utf-8-sig", "utf-8", "iso-8859-1", "cp1252"]
        success = False

        for enc in encodings_to_try:
            try:
                with open(self.chemin_csv, encoding=enc, newline="") as fh:
                    # On teste la lecture d'un bloc pour valider l'encodage
                    try:
                        fh.read(4096)
                        fh.seek(0)
                    except UnicodeDecodeError:
                        continue

                    lecteur = csv.DictReader(fh, delimiter=CSV_DELIMITER)
                    
                    # Nettoyage des noms de colonnes
                    if lecteur.fieldnames:
                        lecteur.fieldnames = [c.strip() for c in lecteur.fieldnames]
                    else:
                        continue

                    # Validation de la présence des colonnes indispensables
                    colonnes_presentes = set(lecteur.fieldnames or [])
                    colonnes_manquantes = REQUIRED_COLUMNS - colonnes_presentes
                    if colonnes_manquantes:
                        # Si les colonnes manquent, c'est peut-être le mauvais encodage qui foire le header
                        continue

                    nb_lignes = 0
                    for num_ligne, ligne in enumerate(lecteur, start=2):
                        machine  = (ligne.get(COL_MACHINE,  "") or "").strip()
                        titre    = (ligne.get(COL_TITLE,    "") or "").strip()
                        cve      = (ligne.get(COL_CVE,      "") or "").strip()
                        severity = (ligne.get(COL_SEVERITY, "") or "Unknown").strip()

                        # FALLBACK : Si le titre est vide, on utilise le début de la description
                        if not titre:
                            desc = (ligne.get(COL_DESC, "") or "").strip()
                            if desc:
                                # Nettoyage : on prend la première phrase ou les 100 premiers caractères
                                titre = desc.split('\n')[0].split('. ')[0][:100].strip()
                                if not titre: titre = "Vulnérabilité sans titre"

                        # Ignorer les lignes vraiment vides (pas de machine ou pas de titre/desc)
                        if not machine or not titre:
                            continue

                        # Regroupement par titre de vulnérabilité
                        groupe = self.groupes[titre]
                        if machine not in groupe["machines"]:
                            groupe["machines"].append(machine)
                        
                        # CVE et sévérité prises de la première occurrence valide
                        if not groupe["cve"] or groupe["cve"] == "N/A":
                            groupe["cve"] = cve
                        if groupe["severity"] == "Unknown":
                            groupe["severity"] = severity

                        nb_lignes += 1
                    
                    success = True
                    logger.info(f"Fichier lu avec succès (encodage : {enc})")
                    break
            except Exception as e:
                logger.debug(f"Échec avec l'encodage {enc} : {e}")
                continue

        if not success:
            logger.error(
                f"Impossible de lire '{self.chemin_csv}'.\n"
                "Assurez-vous que :\n"
                "1. Le fichier est un CSV valide.\n"
                f"2. Le séparateur est bien le point-virgule ('{CSV_DELIMITER}').\n"
                f"3. Les colonnes {REQUIRED_COLUMNS} sont présentes."
            )
            sys.exit(1)

        logger.info(
            f"{nb_lignes} entrée(s) traitée(s) — "
            f"{len(self.groupes)} vulnérabilité(s) distincte(s) détectée(s)."
        )

    # ------------------------------------------------------------------
    # Génération des livrables
    # ------------------------------------------------------------------

    def generer_script_ps1(
        self,
        titre: str,
        cle_kb: str,
        payload_ps: str,
        machines: List[str],
        cve: str,
    ) -> None:
        """Écrit un fichier .ps1 de remédiation WinRM (Invoke-Command)."""
        nom_fichier = f"remediation_{normaliser_nom_fichier(cle_kb)}.ps1"
        chemin_fichier = os.path.join(OUTPUT_DIR, nom_fichier)

        # Tableau PowerShell des machines cibles
        cibles_ps = ",\n    ".join(f'"{m}"' for m in machines)
        horodatage = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        contenu = (
            f"# {'=' * 73}\n"
            f"# Win-Vuln-Remediator — Script généré automatiquement\n"
            f"# Vulnérabilité : {titre}\n"
            f"# CVE           : {cve or 'N/A'}\n"
            f"# Généré le     : {horodatage}\n"
            f"# Cibles        : {len(machines)} machine(s)\n"
            f"# {'=' * 73}\n"
            f"\n"
            f"# ---- Tableau des machines cibles ----\n"
            f"$Cibles = @(\n"
            f"    {cibles_ps}\n"
            f")\n"
            f"\n"
            f"# ---- Bloc de remédiation ----\n"
            f"$ScriptBlock = {{\n"
            f"{payload_ps}\n"
            f"}}\n"
            f"\n"
            f"# ---- Exécution distante via WinRM ----\n"
            f'Write-Host "=== Démarrage remédiation : {titre} ===" -ForegroundColor Cyan\n'
            f'Write-Host "Cibles : $($Cibles -join \', \')" -ForegroundColor Yellow\n'
            f"\n"
            f"Invoke-Command -ComputerName $Cibles -ScriptBlock $ScriptBlock -ErrorAction Continue\n"
            f"\n"
            f'Write-Host "=== Remédiation terminée ===" -ForegroundColor Cyan\n'
        )

        with open(chemin_fichier, "w", encoding="utf-8") as fh:
            fh.write(contenu)

        logger.info(
            f"[PS1 GÉNÉRÉ] {chemin_fichier}  "
            f"({len(machines)} machine(s) : {', '.join(machines)})"
        )

    def afficher_alerte_gpo(
        self,
        titre: str,
        cle_kb: str,
        payload_gpo: str,
        machines: List[str],
        cve: str,
        severity: str,
    ) -> None:
        """Affiche une alerte console structurée pour une remédiation de type GPO."""
        sep = "=" * 72
        machines_fmt = "\n    ".join(f"• {m}" for m in machines)
        # Indentation du payload GPO pour l'affichage console
        payload_fmt = payload_gpo.strip().replace("\n", "\n    ")

        print(
            f"\n{sep}\n"
            f"  [ALERTE GPO] {titre}\n"
            f"  CVE          : {cve or 'N/A'}\n"
            f"  Sévérité     : {severity}\n"
            f"  Machines impactées ({len(machines)}) :\n"
            f"    {machines_fmt}\n"
            f"  Action requise :\n"
            f"    {payload_fmt}\n"
            f"{sep}\n"
        )

    # ------------------------------------------------------------------
    # Dispatch par vulnérabilité
    # ------------------------------------------------------------------

    def _ecrire_rapport_non_couverts(
        self, non_couverts: List[Dict]
    ) -> None:
        """Écrit un CSV listant toutes les vulnérabilités sans remédiation KB."""
        if not non_couverts:
            return
        chemin = os.path.join(OUTPUT_DIR, "unmatched_vulnerabilities.csv")
        with open(chemin, "w", encoding="utf-8-sig", newline="") as fh:
            writer = csv.DictWriter(
                fh,
                fieldnames=["titre", "cve", "severity", "nb_machines", "machines"],
                delimiter=";",
            )
            writer.writeheader()
            for item in sorted(non_couverts, key=lambda x: x["titre"]):
                writer.writerow({
                    "titre": item["titre"],
                    "cve": item["cve"],
                    "severity": item["severity"],
                    "nb_machines": len(item["machines"]),
                    "machines": ", ".join(item["machines"]),
                })
        logger.info(
            f"[RAPPORT] {len(non_couverts)} vulnérabilité(s) non couvertes → {chemin}"
        )

    # ------------------------------------------------------------------
    # Point d'entrée
    # ------------------------------------------------------------------

    def executer(self) -> None:
        """Lance le pipeline complet : parsing → regroupement → livrables."""
        logger.info("=== Win-Vuln-Remediator — démarrage ===")
        self.parser_csv()

        if not self.groupes:
            logger.warning("Aucune vulnérabilité à traiter. Fin du programme.")
            return

        logger.info(f"--- Traitement de {len(self.groupes)} vulnérabilité(s) ---")

        # Passe 1 : agréger les machines par clé KB pour éviter les écrasements
        # (plusieurs titres distincts peuvent mapper sur la même clé KB)
        agregats: Dict[str, Dict] = {}   # cle_kb → {remediation, machines, cve, severity, titre}
        non_couverts: List[Dict] = []

        for titre, info in self.groupes.items():
            cle_kb, remediation = trouver_remediation(titre, info["cve"])
            if remediation is None:
                non_couverts.append({
                    "titre": titre,
                    "cve": info["cve"],
                    "severity": info["severity"],
                    "machines": info["machines"],
                })
                continue

            if cle_kb not in agregats:
                agregats[cle_kb] = {
                    "remediation": remediation,
                    "machines": list(info["machines"]),
                    "cve": info["cve"],
                    "severity": info["severity"],
                    "titre": titre,
                }
            else:
                # Fusionner les machines sans doublon
                existantes = set(agregats[cle_kb]["machines"])
                for m in info["machines"]:
                    if m not in existantes:
                        agregats[cle_kb]["machines"].append(m)
                        existantes.add(m)

        # Passe 2 : générer un livrable unique par clé KB
        for cle_kb, agg in sorted(agregats.items()):
            remediation = agg["remediation"]
            machines = agg["machines"]
            cve = agg["cve"]
            severity = agg["severity"]
            titre = agg["titre"]

            if remediation["type"] == "winrm":
                self.generer_script_ps1(titre, cle_kb, remediation["payload"], machines, cve)
            elif remediation["type"] == "gpo":
                self.afficher_alerte_gpo(titre, cle_kb, remediation["payload"], machines, cve, severity)
            else:
                logger.error(f"Type d'action inconnu '{remediation['type']}' pour clé KB '{cle_kb}'.")

        self._ecrire_rapport_non_couverts(non_couverts)

        logger.info(
            f"=== Traitement terminé — {len(agregats)} remédiation(s) générée(s), "
            f"{len(non_couverts)} non couvertes. Livrables dans : '{OUTPUT_DIR}/' ==="
        )


# ---------------------------------------------------------------------------
# Point d'entrée CLI
# ---------------------------------------------------------------------------

def main() -> None:
    """Résolution du chemin CSV (argument CLI ou fichier par défaut)."""
    if len(sys.argv) > 1:
        chemin_csv = sys.argv[1]
    else:
        chemin_csv = "vulnerabilities.csv"
        logger.info(
            f"Aucun fichier spécifié — utilisation du fichier par défaut : '{chemin_csv}'"
        )

    remediateur = VulnRemediator(chemin_csv)
    remediateur.executer()


if __name__ == "__main__":
    main()
