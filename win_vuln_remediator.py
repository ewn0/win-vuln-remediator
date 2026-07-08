#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Win-Vuln-Remediator
===================
Outil de remédiation automatique des vulnérabilités Windows (Blue Team).
Parse un export CSV/XLSX du SIEM, regroupe les machines par vulnérabilité,
et génère soit des scripts PowerShell (WinRM) soit des recommandations GPO.

Format CSV attendu (délimiteur point-virgule) :
    company_name; agent_name; title; description; severity; detection_time; external_references

Usage :
    python win_vuln_remediator.py [OPTIONS] [chemin_vers_le_csv]

Options :
    --output DIR          Dossier de sortie (défaut : output_remediations)
    --dry-run             Affiche les actions sans générer de fichiers
    --min-severity SEV    Filtre les vulns sous ce seuil : critical|high|medium|low
    --list-kb             Liste toutes les vulnérabilités couvertes et quitte
"""

from __future__ import annotations

import argparse
import csv
import os
import re
import sys
import logging
import unicodedata
from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Optional, Tuple

# Garantit que stdout accepte l'UTF-8 même sur les consoles Windows cp1252
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(errors="replace")

# ---------------------------------------------------------------------------
# Logger
# ---------------------------------------------------------------------------
logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Payloads réutilisables
# ---------------------------------------------------------------------------

WINDOWS_UPDATE_PAYLOAD = (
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
)

CHROME_UPDATE_PAYLOAD = """\
    # Remédiation Google Chrome obsolète
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        winget upgrade --id Google.Chrome --silent `
            --accept-source-agreements --accept-package-agreements
        Write-Host "[OK] Chrome mis à jour sur $env:COMPUTERNAME" -ForegroundColor Green
    } else {
        Write-Warning "[WARN] winget non disponible sur $env:COMPUTERNAME — mise à jour manuelle requise."
    }"""

MOZILLA_UPDATE_PAYLOAD = """\
    # Remédiation Mozilla (Firefox & Thunderbird) obsolète
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        winget upgrade --id Mozilla.Firefox --silent `
            --accept-source-agreements --accept-package-agreements 2>$null
        winget upgrade --id Mozilla.Thunderbird --silent `
            --accept-source-agreements --accept-package-agreements 2>$null
        Write-Host "[OK] Firefox/Thunderbird mis à jour sur $env:COMPUTERNAME" -ForegroundColor Green
    } else {
        Write-Warning "[WARN] winget non disponible sur $env:COMPUTERNAME — mise à jour manuelle requise."
    }"""

ADOBE_UPDATE_PAYLOAD = """\
    # Remédiation Adobe Acrobat / Reader obsolète
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        winget upgrade --id Adobe.Acrobat.Reader.64-bit --silent `
            --accept-source-agreements --accept-package-agreements 2>$null
        Write-Host "[OK] Adobe Acrobat/Reader mis à jour sur $env:COMPUTERNAME" -ForegroundColor Green
    } else {
        Write-Warning "[WARN] winget non disponible sur $env:COMPUTERNAME — mise à jour manuelle requise."
    }"""

DELL_UPDATE_PAYLOAD = """\
    # Remédiation Dell Command Update & SupportAssist obsolète
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        winget upgrade --id Dell.CommandUpdate --silent `
            --accept-source-agreements --accept-package-agreements 2>$null
        winget upgrade --id Dell.CommandUpdate.Universal --silent `
            --accept-source-agreements --accept-package-agreements 2>$null
        winget upgrade --id Dell.SupportAssist --silent `
            --accept-source-agreements --accept-package-agreements 2>$null
        Write-Host "[OK] Dell System Updates mis à jour sur $env:COMPUTERNAME" -ForegroundColor Green
    } else {
        Write-Warning "[WARN] winget non disponible sur $env:COMPUTERNAME — mise à jour manuelle requise."
    }"""

STEAM_UPDATE_PAYLOAD = """\
    # Remédiation Valve Steam obsolète
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        winget upgrade --id Valve.Steam --silent `
            --accept-source-agreements --accept-package-agreements
        Write-Host "[OK] Valve Steam mis à jour sur $env:COMPUTERNAME" -ForegroundColor Green
    } else {
        Write-Warning "[WARN] winget non disponible sur $env:COMPUTERNAME — mise à jour manuelle requise."
    }"""

WEBEX_UPDATE_PAYLOAD = """\
    # Remédiation Cisco Webex obsolète
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        winget upgrade --id Cisco.WebexMeetings --silent `
            --accept-source-agreements --accept-package-agreements 2>$null
        winget upgrade --id Cisco.Webex.App --silent `
            --accept-source-agreements --accept-package-agreements 2>$null
        Write-Host "[OK] Cisco Webex mis à jour sur $env:COMPUTERNAME" -ForegroundColor Green
    } else {
        Write-Warning "[WARN] winget non disponible sur $env:COMPUTERNAME — mise à jour manuelle requise."
    }"""

APPLE_UPDATE_PAYLOAD = """\
    # Remédiation applications Apple (iTunes / iCloud) obsolètes
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        winget upgrade --id Apple.iTunes --silent `
            --accept-source-agreements --accept-package-agreements 2>$null
        winget upgrade --id Apple.iCloud --silent `
            --accept-source-agreements --accept-package-agreements 2>$null
        Write-Host "[OK] Logiciels Apple mis à jour sur $env:COMPUTERNAME" -ForegroundColor Green
    } else {
        Write-Warning "[WARN] winget non disponible sur $env:COMPUTERNAME — mise à jour manuelle requise."
    }"""

ZOOM_UPDATE_PAYLOAD = """\
    # Remédiation Zoom obsolète
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        winget upgrade --id Zoom.Zoom --silent `
            --accept-source-agreements --accept-package-agreements
        Write-Host "[OK] Zoom mis à jour sur $env:COMPUTERNAME" -ForegroundColor Green
    } else {
        Write-Warning "[WARN] winget non disponible sur $env:COMPUTERNAME — mise à jour manuelle requise."
    }"""

TEAMS_UPDATE_PAYLOAD = """\
    # Remédiation Microsoft Teams obsolète
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        winget upgrade --id Microsoft.Teams --silent `
            --accept-source-agreements --accept-package-agreements 2>$null
        winget upgrade --id Microsoft.Teams.Classic --silent `
            --accept-source-agreements --accept-package-agreements 2>$null
        Write-Host "[OK] Microsoft Teams mis à jour sur $env:COMPUTERNAME" -ForegroundColor Green
    } else {
        Write-Warning "[WARN] winget non disponible sur $env:COMPUTERNAME — mise à jour manuelle requise."
    }"""

JAVA_UPDATE_PAYLOAD = """\
    # Remédiation Java obsolète — mise à jour vers Eclipse Temurin LTS (OpenJDK)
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
    }"""

WINRAR_PAYLOAD = 'winget upgrade --id RARLab.WinRAR --silent --accept-source-agreements --accept-package-agreements'
VSCODE_PAYLOAD = 'winget upgrade --id Microsoft.VisualStudioCode --silent --accept-source-agreements --accept-package-agreements'

OFFICE_UPDATE_PAYLOAD = (
    "Appliquer les correctifs Microsoft Office via Windows Update / WSUS :\n"
    "\n"
    "  [Option A — Office Click-to-Run (Microsoft 365 / Office 2019/2021)]\n"
    "    Les mises à jour sont gérées par le service Click-to-Run.\n"
    "    Forcer : Fichier > Compte > Options de mise à jour > Mettre à jour maintenant\n"
    "    GPO   : Config. Ordinateur > Modèles d'admin. > Microsoft Office > Mises à jour\n"
    "            Paramètre : Mettre à jour automatiquement\n"
    "\n"
    "  [Option B — Office MSI (2016 et antérieur)]\n"
    "    Distribuer les correctifs via WSUS ou SCCM/Intune.\n"
    "    Consulter : https://docs.microsoft.com/en-us/officeupdates/\n"
    "\n"
    "  Redémarrage des applications Office requis pour application."
)

# ---------------------------------------------------------------------------
# Knowledge Base
# Clé    : fragment du titre de vulnérabilité ou CVE (recherche insensible)
# Valeur : dict avec 'type' ('winrm' ou 'gpo') et 'payload'
# ---------------------------------------------------------------------------
KNOWLEDGE_BASE: Dict[str, Dict] = {

    # ---- CVEs / Exploits critiques (winrm) ----
    "PrintNightmare": {
        "type": "winrm",
        "payload": """\
    # Remédiation PrintNightmare (CVE-2021-34527)
    Stop-Service -Name Spooler -Force -ErrorAction SilentlyContinue
    Set-Service  -Name Spooler -StartupType Disabled
    Write-Host "[OK] Service Spooler désactivé sur $env:COMPUTERNAME" -ForegroundColor Green""",
    },
    "Log4Shell": {
        "type": "winrm",
        "payload": """\
    # Remédiation Log4Shell (CVE-2021-44228)
    $log4jFiles = Get-ChildItem -Path C:\\ -Recurse -Include "log4j*.jar" `
                    -ErrorAction SilentlyContinue
    if ($log4jFiles) {
        Write-Warning "[WARN] Fichiers Log4j détectés sur $env:COMPUTERNAME :"
        $log4jFiles | Select-Object FullName | Format-List
        Write-Host "ACTION : Mettre à jour vers Log4j >= 2.17.1 ou retirer les fichiers." -ForegroundColor Red
    } else {
        Write-Host "[OK] Aucun fichier Log4j vulnérable sur $env:COMPUTERNAME" -ForegroundColor Green
    }""",
    },
    "ProxyLogon": {
        "type": "winrm",
        "payload": """\
    # Remédiation ProxyLogon (CVE-2021-26855 et al.)
    $exchVersion = (Get-Command exsetup.exe -ErrorAction SilentlyContinue)?.FileVersionInfo.FileVersion
    if ($exchVersion) {
        Write-Warning "[ACTION REQUISE] Exchange détecté (v$exchVersion) sur $env:COMPUTERNAME."
        Write-Host "Appliquer le CU/SU depuis : https://aka.ms/exchangeupdates" -ForegroundColor Yellow
    } else {
        Write-Host "[OK] Exchange non détecté sur $env:COMPUTERNAME" -ForegroundColor Green
    }""",
    },

    # ---- Protocoles réseau (gpo) ----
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
            "  S'assurer également que KB4012212 (Win7/2008R2)\n"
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
            "    Valeur  : Activé (= désactive LLMNR)\n"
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
    "BlueKeep": {
        "type": "gpo",
        "payload": (
            "Remédiation BlueKeep (CVE-2019-0708 — RDP RCE pré-authentification) :\n"
            "\n"
            "  [Patch obligatoire]\n"
            "    KB4499175 (Win7/2008R2) ou KB4499180 (Win8.1/2012R2) via WSUS.\n"
            "\n"
            "  [Atténuation — Activer NLA]\n"
            "    Clé  : HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp\n"
            "    DWORD: UserAuthentication = 1\n"
            "\n"
            "  [Atténuation — Désactiver RDP si non requis]\n"
            "    GPO : Config. Ordinateur > Paramètres Windows > Paramètres de sécurité >\n"
            "          Services système > Remote Desktop Services : Désactivé"
        ),
    },
    "CVE-2019-0708": {
        "type": "gpo",
        "payload": "Voir remédiation BlueKeep — appliquer KB4499175 / KB4499180 et activer NLA sur RDP.",
    },
    "ZeroLogon": {
        "type": "gpo",
        "payload": (
            "Remédiation ZeroLogon (CVE-2020-1472 — Netlogon privilege escalation) :\n"
            "\n"
            "  [Étape 1 — Patch (obligatoire)]\n"
            "    KB4571694 (Server 2019), KB4571685 (2016), KB4571702 (2012R2) via WSUS.\n"
            "\n"
            "  [Étape 2 — Enforcer le canal sécurisé Netlogon]\n"
            "    Clé   : HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters\n"
            "    DWORD : FullSecureChannelProtection = 1\n"
            "\n"
            "  [Surveillance]\n"
            "    Evénements 5827/5828 (blocage) et 5829 (avertissement) dans le journal Système."
        ),
    },
    "CVE-2020-1472": {
        "type": "gpo",
        "payload": "Voir remédiation ZeroLogon — appliquer KB4571694/85/02 et FullSecureChannelProtection = 1.",
    },
    "PetitPotam": {
        "type": "gpo",
        "payload": (
            "Remédiation PetitPotam (CVE-2021-36942 — NTLM relay via EFSRPC) :\n"
            "\n"
            "  [Option A — Activer EPA sur AD CS (recommandé)]\n"
            "    IIS > Authentication > Windows Auth > Advanced Settings > EPA : Required\n"
            "\n"
            "  [Option B — Désactiver NTLM pour AD CS]\n"
            "    IIS > Authentication > Windows Auth > Providers : retirer NTLM (garder Negotiate)\n"
            "\n"
            "  [Option C — Désactiver EFS si non requis]\n"
            "    sc config EFS start=disabled"
        ),
    },
    "Kerberos": {
        "type": "gpo",
        "payload": (
            "Renforcer la configuration Kerberos :\n"
            "\n"
            "  [Désactiver RC4 / Forcer AES]\n"
            "    GPO : Config. Ordinateur > Paramètres Windows > Paramètres de sécurité >\n"
            "          Stratégies locales > Options de sécurité\n"
            "    Paramètre : Sécurité réseau : configurer les types de chiffrement pour Kerberos\n"
            "    Valeur   : AES128_HMAC_SHA1 et AES256_HMAC_SHA1 uniquement\n"
            "\n"
            "  [Protéger les comptes sensibles]\n"
            "    Activer 'Ce compte est sensible et ne peut pas être délégué'\n"
            "    sur les comptes à hauts privilèges et de service."
        ),
    },
    "Spectre": {
        "type": "gpo",
        "payload": (
            "Remédiation Spectre / Meltdown :\n"
            "  Appliquer les microcode updates BIOS du constructeur.\n"
            "  Appliquer les patches Windows Update correspondants.\n"
            "  Vérifier l'état de protection avec le module PowerShell SpeculationControl :\n"
            "    Install-Module SpeculationControl\n"
            "    Get-SpeculationControlSettings"
        ),
    },
    "Meltdown": {
        "type": "gpo",
        "payload": (
            "Remédiation Meltdown (CVE-2017-5754) :\n"
            "  Appliquer les patches Windows Update (KB4056892 et suivants).\n"
            "  Vérifier avec SpeculationControl PowerShell module :\n"
            "    Install-Module SpeculationControl\n"
            "    Get-SpeculationControlSettings"
        ),
    },

    # ---- Navigateurs (winrm) ----
    "Chrome":         {"type": "winrm", "payload": CHROME_UPDATE_PAYLOAD},
    "Chrome Outdated":{"type": "winrm", "payload": CHROME_UPDATE_PAYLOAD},
    "Edge":           {"type": "winrm", "payload": 'winget upgrade --id Microsoft.Edge --silent --accept-source-agreements'},
    "Firefox":        {"type": "winrm", "payload": MOZILLA_UPDATE_PAYLOAD},
    "Thunderbird":    {"type": "winrm", "payload": MOZILLA_UPDATE_PAYLOAD},
    "Mozilla":        {"type": "winrm", "payload": MOZILLA_UPDATE_PAYLOAD},
    "bugzilla.mozilla": {"type": "winrm", "payload": MOZILLA_UPDATE_PAYLOAD},

    # ---- Outils de développement (winrm) ----
    "Git":   {"type": "winrm", "payload": 'winget upgrade --id Git.Git --silent --accept-source-agreements --accept-package-agreements'},
    "Node":  {"type": "winrm", "payload": 'winget upgrade --id OpenJS.NodeJS.LTS --silent --accept-source-agreements --accept-package-agreements'},
    "Python":{"type": "winrm", "payload": 'if (Get-Command winget -ErrorAction SilentlyContinue) { winget upgrade --id Python.Python.3 --silent --accept-source-agreements --accept-package-agreements }'},
    "curl":  {"type": "winrm", "payload": 'winget upgrade --id cURL.cURL --silent --accept-source-agreements --accept-package-agreements'},
    "Java":  {"type": "winrm", "payload": JAVA_UPDATE_PAYLOAD},
    "Visual Studio Code": {"type": "winrm", "payload": VSCODE_PAYLOAD},
    "VS Code":            {"type": "winrm", "payload": VSCODE_PAYLOAD},
    "vscode":             {"type": "winrm", "payload": VSCODE_PAYLOAD},
    "WinSCP":    {"type": "winrm", "payload": 'winget upgrade --id WinSCP.WinSCP --silent --accept-source-agreements --accept-package-agreements'},
    "FileZilla": {"type": "winrm", "payload": 'winget upgrade --id TimKosse.FileZilla.Client --silent --accept-source-agreements --accept-package-agreements'},
    "Wireshark": {"type": "winrm", "payload": 'winget upgrade --id WiresharkFoundation.Wireshark --silent --accept-source-agreements --accept-package-agreements'},
    "VirtualBox":{"type": "winrm", "payload": 'winget upgrade --id Oracle.VirtualBox --silent --accept-source-agreements --accept-package-agreements'},
    "OpenSSL":   {
        "type": "gpo",
        "payload": (
            "Mettre à jour OpenSSL vers la dernière version stable :\n"
            "\n"
            "  [Vérification]\n"
            "    openssl version\n"
            "\n"
            "  [Mise à jour]\n"
            "    Remplacer le binaire OpenSSL via le gestionnaire de paquets de l'application hôte\n"
            "    ou depuis https://www.openssl.org/source/ / https://slproweb.com/products/Win32OpenSSL.html\n"
            "    Redémarrer les services dépendants (Apache, Nginx, etc.)."
        ),
    },

    # ---- Collaboration & communication (winrm) ----
    "Zoom":            {"type": "winrm", "payload": ZOOM_UPDATE_PAYLOAD},
    "Microsoft Teams": {"type": "winrm", "payload": TEAMS_UPDATE_PAYLOAD},
    "Teams":           {"type": "winrm", "payload": TEAMS_UPDATE_PAYLOAD},
    "Skype":  {"type": "winrm", "payload": 'winget upgrade --id Microsoft.Skype --silent --accept-source-agreements --accept-package-agreements'},
    "Slack":  {"type": "winrm", "payload": 'winget upgrade --id SlackTechnologies.Slack --silent --accept-source-agreements --accept-package-agreements'},
    "Webex":        {"type": "winrm", "payload": WEBEX_UPDATE_PAYLOAD},
    "Cisco.Webex":  {"type": "winrm", "payload": WEBEX_UPDATE_PAYLOAD},

    # ---- Adobe ----
    "Adobe Acrobat": {"type": "winrm", "payload": ADOBE_UPDATE_PAYLOAD},
    "Adobe":         {"type": "winrm", "payload": ADOBE_UPDATE_PAYLOAD},
    "Acrobat":       {"type": "winrm", "payload": ADOBE_UPDATE_PAYLOAD},
    "Reader":        {"type": "winrm", "payload": ADOBE_UPDATE_PAYLOAD},
    "Foxit":         {"type": "winrm", "payload": 'winget upgrade --id Foxit.FoxitReader --silent --accept-source-agreements --accept-package-agreements'},

    # ---- Apple ----
    "Apple":              {"type": "winrm", "payload": APPLE_UPDATE_PAYLOAD},
    "support.apple.com":  {"type": "winrm", "payload": APPLE_UPDATE_PAYLOAD},

    # ---- Dell ----
    "Dell Command":  {"type": "winrm", "payload": DELL_UPDATE_PAYLOAD},
    "Dell Update":   {"type": "winrm", "payload": DELL_UPDATE_PAYLOAD},
    "SupportAssist": {"type": "winrm", "payload": DELL_UPDATE_PAYLOAD},

    # ---- Utilitaires système (winrm) ----
    "PuTTY":    {"type": "winrm", "payload": 'winget upgrade --id PuTTY.PuTTY --silent --accept-source-agreements --accept-package-agreements'},
    "WinRAR":   {"type": "winrm", "payload": WINRAR_PAYLOAD},
    "Win-RAR":  {"type": "winrm", "payload": WINRAR_PAYLOAD},
    "win-rar.com": {"type": "winrm", "payload": WINRAR_PAYLOAD},
    "7-Zip":    {"type": "winrm", "payload": 'winget upgrade --id 7zip.7zip --silent --accept-source-agreements'},
    "VLC":      {"type": "winrm", "payload": 'winget upgrade --id VideoLAN.VLC --silent --accept-source-agreements'},
    "LibreOffice": {"type": "winrm", "payload": 'winget upgrade --id TheDocumentFoundation.LibreOffice --silent --accept-source-agreements --accept-package-agreements'},
    "OpenVPN":     {"type": "winrm", "payload": 'winget upgrade --id OpenVPNTechnologies.OpenVPN --silent --accept-source-agreements'},
    "TeamViewer":  {"type": "winrm", "payload": 'winget upgrade --id TeamViewer.TeamViewer --silent --accept-source-agreements --accept-package-agreements'},
    "WhatsApp":    {"type": "winrm", "payload": 'winget upgrade --id WhatsApp.WhatsApp --silent --accept-source-agreements --accept-package-agreements'},
    "PDF24":       {"type": "winrm", "payload": 'winget upgrade --id PDF24.PDF24Creator --silent --accept-source-agreements --accept-package-agreements'},
    "KeePass":     {"type": "winrm", "payload": 'winget upgrade --id DominikReichl.KeePass --silent --accept-source-agreements --accept-package-agreements'},
    "AnyDesk":     {"type": "winrm", "payload": 'winget upgrade --id AnyDesk.AnyDesk --silent --accept-source-agreements --accept-package-agreements'},
    "Notepad++":   {"type": "winrm", "payload": 'winget upgrade --id Notepad++.Notepad++ --silent --accept-source-agreements --accept-package-agreements'},
    "Dropbox":     {"type": "winrm", "payload": 'winget upgrade --id Dropbox.Dropbox --silent --accept-source-agreements --accept-package-agreements'},
    "Malwarebytes":{"type": "winrm", "payload": 'winget upgrade --id Malwarebytes.Malwarebytes --silent --accept-source-agreements --accept-package-agreements'},
    "GIMP":        {"type": "winrm", "payload": 'winget upgrade --id GIMP.GIMP --silent --accept-source-agreements --accept-package-agreements'},
    "Steam":       {"type": "winrm", "payload": STEAM_UPDATE_PAYLOAD},
    "Valve Steam": {"type": "winrm", "payload": STEAM_UPDATE_PAYLOAD},
    "Advanced IP Scanner": {"type": "winrm", "payload": 'winget upgrade --id Famatech.AdvancedIPScanner --silent --accept-source-agreements --accept-package-agreements'},

    # ---- Infra / éditeurs tiers (gpo) ----
    "Microsoft Office": {"type": "gpo", "payload": OFFICE_UPDATE_PAYLOAD},
    "Office":           {"type": "gpo", "payload": OFFICE_UPDATE_PAYLOAD},
    "Secure Boot": {
        "type": "gpo",
        "payload": "Activer le Secure Boot dans le BIOS/UEFI et vérifier 'Secure Boot State' dans MSInfo32.",
    },
    "Bluetooth": {
        "type": "gpo",
        "payload": "Appliquer les mises à jour des pilotes Bluetooth du constructeur (Intel, Realtek, Broadcom) ou désactiver le Bluetooth si non requis.",
    },
    "Veeam": {
        "type": "gpo",
        "payload": "Appliquer d'urgence les correctifs Veeam Backup & Replication (KB4830, KB4771). Consulter https://www.veeam.com/kb4830.",
    },
    "PostgreSQL": {
        "type": "gpo",
        "payload": "Mettre à jour PostgreSQL. Consulter https://www.postgresql.org/support/security/.",
    },
    "VMware": {
        "type": "gpo",
        "payload": "Appliquer les correctifs VMware Workstation / ESXi / vCenter. Consulter https://www.vmware.com/security/advisories.html.",
    },
    "Citrix": {
        "type": "gpo",
        "payload": "Appliquer les correctifs Citrix Workspace / Receiver / ADC. Consulter https://support.citrix.com/securitybulletins.",
    },
    "Apache": {
        "type": "gpo",
        "payload": "Mettre à jour Apache HTTP Server vers la dernière version stable. Consulter https://httpd.apache.org/security/vulnerabilities_24.html.",
    },
    "ChatGPT": {
        "type": "gpo",
        "payload": "Sensibiliser les utilisateurs au risque d'injection HTML/SVG sur ChatGPT. Recommander l'utilisation de navigateurs avec isolation/sandbox renforcée.",
    },
    "Cisco": {
        "type": "gpo",
        "payload": "Mettre à jour les composants Cisco (Webex, AnyConnect, Intelligent Proximity). Consulter https://sec.cloudapps.cisco.com/security/center/publicationListing.x.",
    },

    # ---- Composants Windows (gpo / WU) ----
    "Windows":                {"type": "gpo", "payload": WINDOWS_UPDATE_PAYLOAD},
    "ASP.NET":                {"type": "gpo", "payload": WINDOWS_UPDATE_PAYLOAD},
    ".NET":                   {"type": "gpo", "payload": (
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
    )},
    "msrc.microsoft":             {"type": "gpo", "payload": WINDOWS_UPDATE_PAYLOAD},
    "portal.msrc":                {"type": "gpo", "payload": WINDOWS_UPDATE_PAYLOAD},
    "microsoft.com/update-guide": {"type": "gpo", "payload": WINDOWS_UPDATE_PAYLOAD},
    "Active Directory":   {"type": "gpo", "payload": WINDOWS_UPDATE_PAYLOAD},
    "Hyper-V":            {"type": "gpo", "payload": WINDOWS_UPDATE_PAYLOAD},
    "BitLocker":          {"type": "gpo", "payload": WINDOWS_UPDATE_PAYLOAD},
    "BranchCache":        {"type": "gpo", "payload": WINDOWS_UPDATE_PAYLOAD},
    "DHCP":               {"type": "gpo", "payload": WINDOWS_UPDATE_PAYLOAD},
    "Remote Desktop":     {"type": "gpo", "payload": WINDOWS_UPDATE_PAYLOAD},
    "Failover Cluster":   {"type": "gpo", "payload": WINDOWS_UPDATE_PAYLOAD},
    "GDI+":               {"type": "gpo", "payload": WINDOWS_UPDATE_PAYLOAD},
    "Kernel Streaming":   {"type": "gpo", "payload": WINDOWS_UPDATE_PAYLOAD},
    "DCOM":               {"type": "gpo", "payload": WINDOWS_UPDATE_PAYLOAD},
    "UrlMon":             {"type": "gpo", "payload": WINDOWS_UPDATE_PAYLOAD},
    "MSHTML":             {"type": "gpo", "payload": WINDOWS_UPDATE_PAYLOAD},
    "Microsoft Graphics": {"type": "gpo", "payload": WINDOWS_UPDATE_PAYLOAD},
}

# ---------------------------------------------------------------------------
# Constantes
# ---------------------------------------------------------------------------
DEFAULT_OUTPUT_DIR = "output_remediations"
CSV_DELIMITER      = ";"
SEVERITY_ORDER     = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}

SYNONYMES: Dict[str, List[str]] = {
    "company_name":       ["company_name", "entreprise"],
    "agent_name":         ["agent_name", "poste", "machine", "agent"],
    "title":              ["title", "package", "produit", "logiciel", "vulnerability", "cve"],
    "description":        ["description", "desc"],
    "severity":           ["severity", "severite", "svrit"],
    "detection_time":     ["detection_time", "detecte le", "detection", "dtect le"],
    "external_references":["external_references", "references", "rfrences", "cve", "references externe"],
}

# ---------------------------------------------------------------------------
# Utilitaires module-level
# ---------------------------------------------------------------------------

def _normaliser(s: str) -> str:
    return "".join(
        c for c in unicodedata.normalize("NFD", s)
        if unicodedata.category(c) != "Mn"
    ).lower().strip()


def _build_col_mapping(fieldnames: List[str]) -> Dict[str, Optional[str]]:
    """CSV : associe nom interne → nom réel de l'en-tête."""
    normalized = {_normaliser(f): f for f in fieldnames}
    return {
        col: next((normalized[opt] for opt in opts if opt in normalized), None)
        for col, opts in SYNONYMES.items()
    }


def _build_col_mapping_excel(fieldnames: List[str]) -> Dict[str, Optional[int]]:
    """Excel : associe nom interne → index de colonne."""
    normalized = {_normaliser(f): i for i, f in enumerate(fieldnames) if f}
    return {
        col: next((normalized[opt] for opt in opts if opt in normalized), None)
        for col, opts in SYNONYMES.items()
    }


def normaliser_nom_fichier(texte: str) -> str:
    return "".join(c if c.isalnum() else "_" for c in texte).lower()


def trouver_remediation(titre: str, cve: str = "") -> Tuple[Optional[str], Optional[Dict]]:
    # Priorité 1 : match sur le titre seul (évite les faux positifs via les URLs CVE)
    titre_lower = titre.lower()
    for cle, remediation in KNOWLEDGE_BASE.items():
        pattern = r"(?<![a-z\d])" + re.escape(cle.lower()) + r"(?![a-z\d])"
        if re.search(pattern, titre_lower):
            return cle, remediation
    # Priorité 2 : fallback sur titre + références CVE (pour les clés de type URL)
    if cve:
        recherche = f"{titre} {cve}".lower()
        for cle, remediation in KNOWLEDGE_BASE.items():
            pattern = r"(?<![a-z\d])" + re.escape(cle.lower()) + r"(?![a-z\d])"
            if re.search(pattern, recherche):
                return cle, remediation
    return None, None


def severity_rank(sev: str) -> int:
    return SEVERITY_ORDER.get(sev.lower(), 0)


# ---------------------------------------------------------------------------
# Classe principale
# ---------------------------------------------------------------------------

class VulnRemediator:
    """Orchestrateur Win-Vuln-Remediator : parsing → regroupement → livrables."""

    def __init__(
        self,
        chemin_csv: str,
        output_dir: str = DEFAULT_OUTPUT_DIR,
        dry_run: bool = False,
        min_severity: int = 0,
    ) -> None:
        self.chemin_csv   = chemin_csv
        self.output_dir   = output_dir
        self.dry_run      = dry_run
        self.min_severity = min_severity
        self.groupes: Dict[str, Dict] = defaultdict(
            lambda: {"machines": [], "cve": "", "severity": "Unknown"}
        )
        if not dry_run:
            self._creer_dossier_output()

    # ------------------------------------------------------------------
    # Init
    # ------------------------------------------------------------------

    def _creer_dossier_output(self) -> None:
        os.makedirs(self.output_dir, exist_ok=True)
        logger.info(f"Dossier de sortie : '{self.output_dir}/'")

    # ------------------------------------------------------------------
    # Parsing CSV
    # ------------------------------------------------------------------

    def parser_csv(self) -> None:
        if self.chemin_csv.lower().endswith((".xlsx", ".xlsm", ".xltx", ".xltm")):
            self.parser_excel()
            return

        if not os.path.isfile(self.chemin_csv):
            logger.error(f"Fichier introuvable : '{self.chemin_csv}'")
            sys.exit(1)

        for enc in ["utf-8-sig", "utf-8", "iso-8859-1", "cp1252"]:
            try:
                with open(self.chemin_csv, encoding=enc, newline="") as fh:
                    try:
                        fh.read(4096)
                        fh.seek(0)
                    except UnicodeDecodeError:
                        continue

                    lecteur = csv.DictReader(fh, delimiter=CSV_DELIMITER)
                    if not lecteur.fieldnames:
                        continue
                    lecteur.fieldnames = [c.strip() for c in lecteur.fieldnames]
                    mapping = _build_col_mapping(lecteur.fieldnames)

                    if not mapping["agent_name"] or not mapping["title"]:
                        continue

                    nb = self._ingerer_lignes_csv(lecteur, mapping)
                    logger.info(f"Fichier lu (encodage : {enc})")
                    logger.info(
                        f"{nb} entrée(s) traitée(s) — "
                        f"{len(self.groupes)} vulnérabilité(s) distincte(s)."
                    )
                    return
            except Exception as e:
                logger.debug(f"Échec encodage {enc} : {e}")

        logger.error(
            f"Impossible de lire '{self.chemin_csv}'.\n"
            f"Séparateur attendu : '{CSV_DELIMITER}' ; "
            f"colonnes obligatoires : agent_name + title."
        )
        sys.exit(1)

    def _ingerer_lignes_csv(self, lecteur: csv.DictReader, mapping: Dict) -> int:
        col_machine  = mapping["agent_name"]
        col_title    = mapping["title"]
        col_cve      = mapping["external_references"]
        col_severity = mapping["severity"]
        col_desc     = mapping["description"]
        nb = 0
        for ligne in lecteur:
            machine  = (ligne.get(col_machine, "") or "").strip()
            titre    = (ligne.get(col_title, "") or "").strip()
            cve      = (ligne.get(col_cve, "") or "").strip() if col_cve else ""
            severity = (ligne.get(col_severity, "") or "Unknown").strip() if col_severity else "Unknown"
            if not titre and col_desc:
                desc = (ligne.get(col_desc, "") or "").strip()
                if desc:
                    titre = desc.split("\n")[0].split(". ")[0][:100].strip() or "Vulnérabilité sans titre"
            if not machine or not titre:
                continue
            self._ingerer_ligne(machine, titre, cve, severity)
            nb += 1
        return nb

    # ------------------------------------------------------------------
    # Parsing Excel
    # ------------------------------------------------------------------

    def parser_excel(self) -> None:
        if not os.path.isfile(self.chemin_csv):
            logger.error(f"Fichier introuvable : '{self.chemin_csv}'")
            sys.exit(1)
        try:
            import openpyxl
        except ImportError:
            logger.error("'openpyxl' requis pour les fichiers Excel : pip install openpyxl")
            sys.exit(1)
        try:
            wb    = openpyxl.load_workbook(self.chemin_csv, data_only=True, read_only=True)
            sheet = wb.active
            rows  = sheet.iter_rows(values_only=True)
            try:
                raw_headers = next(rows)
            except StopIteration:
                logger.error("Fichier Excel vide.")
                sys.exit(1)

            headers = [str(h).strip() if h is not None else "" for h in raw_headers]
            midx    = _build_col_mapping_excel(headers)

            if midx["agent_name"] is None or midx["title"] is None:
                logger.error("Colonnes agent_name / title introuvables dans le fichier Excel.")
                sys.exit(1)

            def gv(row: tuple, idx: Optional[int]) -> str:
                if idx is None or idx >= len(row):
                    return ""
                v = row[idx]
                return str(v).strip() if v is not None else ""

            nb = 0
            for row in rows:
                if not row or not any(c is not None for c in row):
                    continue
                machine  = gv(row, midx["agent_name"])
                titre    = gv(row, midx["title"])
                cve      = gv(row, midx["external_references"])
                severity = gv(row, midx["severity"]) or "Unknown"
                if not titre:
                    desc = gv(row, midx["description"])
                    if desc:
                        titre = desc.split("\n")[0].split(". ")[0][:100].strip() or "Vulnérabilité sans titre"
                if not machine or not titre:
                    continue
                self._ingerer_ligne(machine, titre, cve, severity)
                nb += 1

            logger.info(
                f"Fichier Excel lu — {nb} entrée(s), "
                f"{len(self.groupes)} vulnérabilité(s) distincte(s)."
            )
        except Exception as e:
            logger.error(f"Erreur lecture Excel : {e}")
            sys.exit(1)

    # ------------------------------------------------------------------
    # Ingestion commune
    # ------------------------------------------------------------------

    def _ingerer_ligne(self, machine: str, titre: str, cve: str, severity: str) -> None:
        groupe = self.groupes[titre]
        if machine not in groupe["machines"]:
            groupe["machines"].append(machine)
        if not groupe["cve"] or groupe["cve"] == "N/A":
            groupe["cve"] = cve
        if groupe["severity"] == "Unknown":
            groupe["severity"] = severity

    # ------------------------------------------------------------------
    # Génération des livrables
    # ------------------------------------------------------------------

    def generer_script_ps1(
        self, titre: str, cle_kb: str, payload: str, machines: List[str], cve: str
    ) -> None:
        nom     = f"remediation_{normaliser_nom_fichier(cle_kb)}.ps1"
        chemin  = os.path.join(self.output_dir, nom)
        cibles  = ",\n    ".join(f'"{m}"' for m in machines)
        horodat = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        slug    = normaliser_nom_fichier(cle_kb)

        entete = (
            f"# {'=' * 73}\n"
            f"# Win-Vuln-Remediator — Script généré automatiquement\n"
            f"# Vulnérabilité : {titre}\n"
            f"# CVE           : {cve or 'N/A'}\n"
            f"# Généré le     : {horodat}\n"
            f"# Cibles        : {len(machines)} machine(s)\n"
            f"# {'=' * 73}\n\n"
            f"$Cibles = @(\n    {cibles}\n)\n\n"
        )

        # Tout le corps est enveloppé dans "& { ... }" : si ce script est collé
        # directement dans une console PowerShell déjà ouverte (plutôt qu'exécuté
        # en tant que fichier .ps1), un "exit" fermerait toute la fenêtre. "return"
        # à l'intérieur d'un bloc de script invoqué via "&" n'arrête que ce bloc.
        ouverture_bloc = "& {\n"
        fermeture_bloc = "}\n"

        verification = (
            "# --- Étape 1/3 : vérification de la connectivité WinRM --------------------\n"
            "# Un nom de machine peut resoudre vers plusieurs IP (VPN, VMware, Hyper-V...).\n"
            "# On teste chaque IP resolue et on retient celle qui repond reellement a WinRM,\n"
            "# plutot que de se fier a la premiere IP DNS venue.\n"
            'Write-Host "`n=== Vérification de la connectivité WinRM ===" -ForegroundColor Cyan\n'
            "$Joignables   = @()\n"
            "$Injoignables = @()\n"
            "foreach ($m in $Cibles) {\n"
            "    $ipRetenue = $null\n"
            "    $ipsATester = @($m)\n"
            "    try {\n"
            "        $resolues = (Resolve-DnsName -Name $m -Type A -ErrorAction Stop).IPAddress\n"
            "        if ($resolues) { $ipsATester = @($resolues) }\n"
            "    } catch { }\n"
            "    foreach ($ip in $ipsATester) {\n"
            "        if (Test-WSMan -ComputerName $ip -ErrorAction SilentlyContinue) {\n"
            "            $ipRetenue = $ip\n"
            "            break\n"
            "        }\n"
            "    }\n"
            "    if ($ipRetenue) {\n"
            "        $Joignables += [PSCustomObject]@{ Nom = $m; IP = $ipRetenue }\n"
            "    } else {\n"
            "        $Injoignables += $m\n"
            '        Write-Warning "[HORS LIGNE] $m injoignable via WinRM (toutes les IP resolues testees) — ignoré."\n'
            "    }\n"
            "}\n"
            "if ($Injoignables.Count -gt 0) {\n"
            "    Write-Host \"$($Injoignables.Count) machine(s) injoignable(s) : $($Injoignables -join ', ')\" -ForegroundColor Yellow\n"
            "}\n"
            "if ($Joignables.Count -eq 0) {\n"
            '    Write-Host "Aucune machine joignable — arrêt du script." -ForegroundColor Red\n'
            "    return\n"
            "}\n\n"
        )

        confirmation = (
            "# --- Étape 2/3 : confirmation ----------------------------------------------\n"
            f'Write-Host "`n=== Remédiation : {titre} ===" -ForegroundColor Cyan\n'
            f'Write-Host "CVE     : {cve or "N/A"}" -ForegroundColor DarkGray\n'
            "Write-Host \"Cibles  : $($Joignables.Nom -join ', ')\" -ForegroundColor Yellow\n"
            '$Confirmation = Read-Host "`nTaper OUI pour lancer la remédiation sur $($Joignables.Count) machine(s)"\n'
            "if ($Confirmation -ne 'OUI') {\n"
            "    Write-Host \"Annulé par l'utilisateur.\" -ForegroundColor Red\n"
            "    return\n"
            "}\n\n"
        )

        execution = (
            "# --- Étape 3/3 : exécution + journal -----------------------------------------\n"
            "# On exécute via le NOM (pas l'IP retenue à l'étape 1) : Invoke-Command utilise\n"
            "# Kerberos par défaut, qui ne s'authentifie pas sur une IP brute sans configurer\n"
            "# TrustedHosts (moins sûr). Si l'exécution échoue alors que la machine a répondu\n"
            "# à l'étape 1, c'est un signal utile : le réseau/service est bon, mais l'écouteur\n"
            "# WinRM associé au nom de cette machine a un problème de configuration à corriger.\n"
            f"$LogFile = \"deploiement_{slug}_$(Get-Date -Format 'yyyyMMdd_HHmmss').log\"\n"
            "Start-Transcript -Path $LogFile -Append | Out-Null\n\n"
            "$ScriptBlock = {\n"
            f"{payload}\n"
            "}\n\n"
            "$Resultats = foreach ($cible in $Joignables) {\n"
            "    try {\n"
            "        Invoke-Command -ComputerName $cible.Nom -ScriptBlock $ScriptBlock -ErrorAction Stop\n"
            "        [PSCustomObject]@{ Machine = $cible.Nom; Statut = 'OK' }\n"
            "    } catch {\n"
            '        Write-Warning "[ÉCHEC] $($cible.Nom) : $($_.Exception.Message)"\n'
            "        [PSCustomObject]@{ Machine = $cible.Nom; Statut = 'ÉCHEC' }\n"
            "    }\n"
            "}\n\n"
            'Write-Host "`n=== Résumé ===" -ForegroundColor Cyan\n'
            "$Resultats | Format-Table -AutoSize | Out-String | Write-Host\n\n"
            "Stop-Transcript | Out-Null\n"
            'Write-Host "Journal complet : $LogFile" -ForegroundColor DarkGray\n'
        )

        contenu = (
            entete
            + ouverture_bloc
            + verification
            + confirmation
            + execution
            + fermeture_bloc
        )
        if self.dry_run:
            logger.info(f"[DRY-RUN] PS1 : {chemin}  ({len(machines)} machine(s))")
            return
        with open(chemin, "w", encoding="utf-8") as fh:
            fh.write(contenu)
        logger.info(f"[PS1] {chemin}  ({len(machines)} machine(s) : {', '.join(machines)})")

    def _formater_alerte_gpo(
        self, titre: str, payload_gpo: str, machines: List[str], cve: str, severity: str
    ) -> str:
        sep          = "=" * 72
        machines_fmt = "\n    ".join(f"• {m}" for m in machines)
        payload_fmt  = payload_gpo.strip().replace("\n", "\n    ")
        return (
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

    def _ecrire_rapport_non_couverts(self, non_couverts: List[Dict]) -> None:
        chemin = os.path.join(self.output_dir, "unmatched_vulnerabilities.csv")
        if not non_couverts:
            if os.path.exists(chemin):
                try:
                    os.remove(chemin)
                except Exception:
                    pass
            return
        if self.dry_run:
            logger.info(f"[DRY-RUN] {len(non_couverts)} vuln(s) non couvertes (CSV non écrit)")
            return
        with open(chemin, "w", encoding="utf-8-sig", newline="") as fh:
            writer = csv.DictWriter(
                fh,
                fieldnames=["titre", "cve", "severity", "nb_machines", "machines"],
                delimiter=";",
            )
            writer.writeheader()
            for item in sorted(non_couverts, key=lambda x: x["titre"]):
                writer.writerow({
                    "titre":       item["titre"],
                    "cve":         item["cve"],
                    "severity":    item["severity"],
                    "nb_machines": len(item["machines"]),
                    "machines":    ", ".join(item["machines"]),
                })
        logger.info(f"[RAPPORT] {len(non_couverts)} non couvertes → {chemin}")

    def _ecrire_rapport_gpo(self, alertes: List[str]) -> None:
        if not alertes or self.dry_run:
            return
        chemin  = os.path.join(self.output_dir, "gpo_recommendations.txt")
        horodat = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(chemin, "w", encoding="utf-8") as fh:
            fh.write(f"# Win-Vuln-Remediator — Recommandations GPO\n# Généré le : {horodat}\n")
            for bloc in alertes:
                fh.write(bloc)
        logger.info(f"[GPO] Recommandations → {chemin}")

    def _afficher_tableau_resume(self, agregats: Dict, non_couverts: List[Dict]) -> None:
        W = 80
        print("\n" + "-" * W)
        print(f"  {'VULNERABILITE':<42} {'TYPE':<8} {'SEVERITE':<10} {'MACHINES':>6}")
        print("-" * W)
        for cle_kb, agg in sorted(agregats.items()):
            t = agg["titre"]
            t = t[:41] + "..." if len(t) > 42 else t
            print(f"  {t:<42} {agg['remediation']['type']:<8} {agg['severity']:<10} {len(agg['machines']):>6}")
        if non_couverts:
            print("-" * W)
            for item in sorted(non_couverts, key=lambda x: (-severity_rank(x["severity"]), x["titre"])):
                t = item["titre"]
                t = t[:41] + "..." if len(t) > 42 else t
                print(f"  {t:<42} {'--':<8} {item['severity']:<10} {len(item['machines']):>6}  [NON COUVERTE]")
        print("-" * W)
        nb_ps1 = sum(1 for a in agregats.values() if a["remediation"]["type"] == "winrm")
        nb_gpo = sum(1 for a in agregats.values() if a["remediation"]["type"] == "gpo")
        print(
            f"  {len(agregats)} remediation(s) : {nb_ps1} script(s) PS1 + {nb_gpo} GPO  "
            f"| {len(non_couverts)} non couverte(s)\n"
        )

    # ------------------------------------------------------------------
    # Pipeline
    # ------------------------------------------------------------------

    def executer(self) -> None:
        logger.info("=== Win-Vuln-Remediator — démarrage ===")
        self.parser_csv()

        if not self.groupes:
            logger.warning("Aucune vulnérabilité à traiter.")
            return

        agregats:    Dict[str, Dict] = {}
        non_couverts: List[Dict]     = []

        for titre, info in self.groupes.items():
            if severity_rank(info["severity"]) < self.min_severity:
                continue
            cle_kb, remediation = trouver_remediation(titre, info["cve"])
            if remediation is None:
                non_couverts.append({
                    "titre":    titre,
                    "cve":      info["cve"],
                    "severity": info["severity"],
                    "machines": info["machines"],
                })
                continue
            if cle_kb not in agregats:
                agregats[cle_kb] = {
                    "remediation": remediation,
                    "machines":    list(info["machines"]),
                    "cve":         info["cve"],
                    "severity":    info["severity"],
                    "titre":       titre,
                }
            else:
                existantes = set(agregats[cle_kb]["machines"])
                for m in info["machines"]:
                    if m not in existantes:
                        agregats[cle_kb]["machines"].append(m)
                        existantes.add(m)

        alertes_gpo: List[str] = []
        for cle_kb, agg in sorted(agregats.items()):
            r = agg["remediation"]
            if r["type"] == "winrm":
                self.generer_script_ps1(agg["titre"], cle_kb, r["payload"], agg["machines"], agg["cve"])
            elif r["type"] == "gpo":
                texte = self._formater_alerte_gpo(
                    agg["titre"], r["payload"], agg["machines"], agg["cve"], agg["severity"]
                )
                alertes_gpo.append(texte)
                if not self.dry_run:
                    print(texte)
                else:
                    logger.info(f"[DRY-RUN] GPO : {agg['titre']} ({len(agg['machines'])} machine(s))")

        self._ecrire_rapport_non_couverts(non_couverts)
        self._ecrire_rapport_gpo(alertes_gpo)
        self._afficher_tableau_resume(agregats, non_couverts)

        logger.info(
            f"=== Terminé — {len(agregats)} remédiation(s), "
            f"{len(non_couverts)} non couvertes. Livrables → '{self.output_dir}/' ==="
        )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="win_vuln_remediator",
        description=(
            "Win-Vuln-Remediator — Remédiation automatique des vulnérabilités Windows (Blue Team).\n"
            "Parse un export CSV/XLSX du SIEM et génère des scripts PowerShell (WinRM) ou des\n"
            "recommandations GPO pour chaque vulnérabilité détectée."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "fichier",
        nargs="?",
        default=None,
        metavar="FICHIER",
        help="Chemin vers le fichier CSV ou XLSX (défaut : alertes_vulnerabilite.xlsx ou vulnerabilities.csv)",
    )
    parser.add_argument(
        "--output", "-o",
        default=DEFAULT_OUTPUT_DIR,
        metavar="DIR",
        help=f"Dossier de sortie des livrables (défaut : {DEFAULT_OUTPUT_DIR})",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Simule le traitement sans écrire de fichiers",
    )
    parser.add_argument(
        "--min-severity",
        choices=["critical", "high", "medium", "low"],
        default=None,
        metavar="SEV",
        help="Seuil minimum de sévérité : critical | high | medium | low",
    )
    parser.add_argument(
        "--list-kb",
        action="store_true",
        help="Affiche toutes les vulnérabilités couvertes par la KB et quitte",
    )
    return parser.parse_args()


def list_kb() -> None:
    """Affiche la liste complète des entrées de la Knowledge Base."""
    W = 80
    print(f"\nKnowledge Base Win-Vuln-Remediator -- {len(KNOWLEDGE_BASE)} entree(s)\n" + "-" * W)
    print(f"  {'CLE KB':<35} {'TYPE':<8} EXTRAIT DU PAYLOAD")
    print("-" * W)
    seen_payloads: Dict[int, str] = {}
    for cle, entry in sorted(KNOWLEDGE_BASE.items()):
        payload_id = id(entry["payload"])
        if payload_id in seen_payloads:
            extrait = f"→ voir '{seen_payloads[payload_id]}'"
        else:
            seen_payloads[payload_id] = cle
            first_line = entry["payload"].strip().splitlines()[0].lstrip("# ").strip()
            extrait = first_line[:36] + ("…" if len(first_line) > 36 else "")
        print(f"  {cle:<35} {entry['type']:<8} {extrait}")
    print("-" * W + "\n")


def main() -> None:
    args = parse_args()

    if args.list_kb:
        list_kb()
        return

    if args.fichier:
        chemin = args.fichier
    else:
        chemin = "alertes_vulnerabilite.xlsx"
        if not os.path.exists(chemin):
            chemin = "vulnerabilities.csv"
        logger.info(f"Aucun fichier spécifié — utilisation par défaut : '{chemin}'")

    min_sev = SEVERITY_ORDER.get(args.min_severity, 0) if args.min_severity else 0

    if args.dry_run:
        logger.info("[DRY-RUN] Mode simulation activé — aucun fichier ne sera créé.")

    remediateur = VulnRemediator(
        chemin_csv=chemin,
        output_dir=args.output,
        dry_run=args.dry_run,
        min_severity=min_sev,
    )
    remediateur.executer()


if __name__ == "__main__":
    main()
