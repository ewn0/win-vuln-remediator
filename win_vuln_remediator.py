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


def trouver_remediation(titre: str) -> Tuple[Optional[str], Optional[Dict]]:
    """
    Cherche dans la KB la remédiation dont la clé est contenue dans le titre.
    Retourne (clé_kb, remédiation) ou (None, None) si non répertoriée.
    """
    titre_lower = titre.lower()
    for cle, remediation in KNOWLEDGE_BASE.items():
        if cle.lower() in titre_lower:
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
        """Lit le fichier CSV (délimiteur ';'), valide les colonnes, et regroupe par vulnérabilité."""
        if not os.path.isfile(self.chemin_csv):
            logger.error(f"Fichier introuvable : '{self.chemin_csv}'")
            sys.exit(1)

        try:
            with open(self.chemin_csv, encoding=CSV_ENCODING, newline="") as fh:
                lecteur = csv.DictReader(fh, delimiter=CSV_DELIMITER)

                # Nettoyage des noms de colonnes (espaces résiduels autour du délimiteur)
                if lecteur.fieldnames:
                    lecteur.fieldnames = [c.strip() for c in lecteur.fieldnames]

                # Validation de la présence des colonnes indispensables
                colonnes_presentes = set(lecteur.fieldnames or [])
                colonnes_manquantes = REQUIRED_COLUMNS - colonnes_presentes
                if colonnes_manquantes:
                    logger.error(
                        f"Colonnes manquantes dans le CSV : {colonnes_manquantes}\n"
                        f"Colonnes trouvées : {colonnes_presentes}\n"
                        f"Délimiteur utilisé : '{CSV_DELIMITER}'"
                    )
                    sys.exit(1)

                nb_lignes = 0
                for num_ligne, ligne in enumerate(lecteur, start=2):
                    machine  = (ligne.get(COL_MACHINE,  "") or "").strip()
                    titre    = (ligne.get(COL_TITLE,    "") or "").strip()
                    cve      = (ligne.get(COL_CVE,      "") or "").strip()
                    severity = (ligne.get(COL_SEVERITY, "") or "Unknown").strip()

                    # Ignorer les lignes incomplètes
                    if not machine or not titre:
                        logger.warning(
                            f"Ligne {num_ligne} ignorée (agent_name ou title vide) : {dict(ligne)}"
                        )
                        continue

                    # Regroupement par titre de vulnérabilité
                    groupe = self.groupes[titre]
                    if machine not in groupe["machines"]:
                        groupe["machines"].append(machine)
                    # CVE et sévérité prises de la première occurrence valide
                    if not groupe["cve"]:
                        groupe["cve"] = cve
                    if groupe["severity"] == "Unknown":
                        groupe["severity"] = severity

                    nb_lignes += 1

        except csv.Error as exc:
            logger.error(f"Erreur de parsing CSV : {exc}")
            sys.exit(1)
        except UnicodeDecodeError:
            logger.error(
                f"Impossible de lire '{self.chemin_csv}' en {CSV_ENCODING}. "
                "Vérifiez l'encodage du fichier (attendu : UTF-8 ou UTF-8 BOM)."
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

    def traiter_vulnerabilite(self, titre: str, info: Dict) -> None:
        """
        Recherche la remédiation dans la KB et dispatche selon le type
        ('winrm' → génère un .ps1 / 'gpo' → alerte console).
        Avertit si la vulnérabilité n'est pas répertoriée.
        """
        machines = info["machines"]
        cve = info["cve"]
        severity = info["severity"]

        cle_kb, remediation = trouver_remediation(titre)

        if remediation is None:
            logger.warning(
                f"[NON RÉPERTORIÉE] '{titre}' ({cve or 'pas de CVE'}) — "
                f"{len(machines)} machine(s) impactée(s) : {', '.join(machines)}. "
                "Aucune remédiation automatique disponible dans la KB."
            )
            return

        type_action = remediation["type"]
        payload = remediation["payload"]

        if type_action == "winrm":
            self.generer_script_ps1(titre, cle_kb, payload, machines, cve)
        elif type_action == "gpo":
            self.afficher_alerte_gpo(titre, cle_kb, payload, machines, cve, severity)
        else:
            logger.error(
                f"Type d'action inconnu '{type_action}' pour '{titre}' dans la KB."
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
        for titre in sorted(self.groupes):
            self.traiter_vulnerabilite(titre, self.groupes[titre])

        logger.info(f"=== Traitement terminé. Livrables dans : '{OUTPUT_DIR}/' ===")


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
