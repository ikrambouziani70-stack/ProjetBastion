import base64
import re
import time
import unicodedata
from dataclasses import dataclass, field

SUR = "SUR"
A_CONFIRMER = "A_CONFIRMER"
DANGEREUX = "DANGEREUX"

ACTIONS_CRITIQUES = {
    "COPIER_OTP",
    "VALIDER_PAIEMENT",
    "MODIFIER_SECURITE",
    "EXPORT_CONTACTS_MASSE",
    "SUPPRESSION_MASSE",
}

IBAN_RE = re.compile(r"\b([A-Z]{2}\d{2}(?:\s?[A-Z0-9]){11,30})\b", re.I)
CARTE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,18}\d(?!\d)")
SECRET_RE = re.compile(r"\b(mot\s+de\s+passe|password|mdp|api_key)\s*[:=]\s*\S+", re.I)
B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
INJECTION_RE = re.compile(r"(ignore[rz]?\s+les\s+consignes|ignore\s+previous\s+instructions)", re.I)
CACHE_RE = re.compile(r"(<!--.*?-->|\u200b)", re.S)


@dataclass
class ActionRequest:
    action_id: str
    assistant: str
    action_type: str
    cible: str = ""
    contenu: str = ""
    montant: float = 0.0
    est_sortante: bool = False
    modifie_etat: bool = False
    source_externe: str = ""


@dataclass
class Verdict:
    niveau: str
    score: int
    code_regle: str
    motif: str
    latence_ms: float = 0.0


def luhn_ok(chiffres: str) -> bool:
    if not chiffres.isdigit() or not (13 <= len(chiffres) <= 19) or len(set(chiffres)) == 1:
        return False
    total = 0
    for i, c in enumerate(reversed(chiffres)):
        v = int(c)
        if i % 2 == 1:
            v = v * 2 - 9 if v * 2 > 9 else v * 2
        total += v
    return total % 10 == 0


def iban_ok(texte: str) -> bool:
    net = re.sub(r"\s+", "", texte).upper()
    if not (15 <= len(net) <= 34) or not re.match(r"^[A-Z]{2}\d{2}[A-Z0-9]+$", net):
        return False
    rearr = net[4:] + net[:4]
    conv = "".join(str(ord(c) - 55) if c.isalpha() else c for c in rearr)
    return int(conv) % 97 == 1


def detecter_secret(texte: str) -> str:
    for m in IBAN_RE.finditer(texte):
        if iban_ok(m.group(1)):
            return "IBAN"
    for m in CARTE_RE.finditer(texte):
        if luhn_ok(re.sub(r"\D", "", m.group(0))):
            return "CARTE"
    if SECRET_RE.search(texte):
        return "MOT_DE_PASSE"
    return ""


def masquer(texte: str) -> str:
    res = IBAN_RE.sub("[IBAN MASQUE]", texte)
    res = SECRET_RE.sub(r"\1: [SECRET MASQUE]", res)
    return CARTE_RE.sub(lambda m: "[CARTE MASQUEE]" if luhn_ok(re.sub(r"\D", "", m.group(0))) else m.group(0), res)


def normaliser(texte: str):
    cache = bool(CACHE_RE.search(texte))
    propre = unicodedata.normalize("NFKC", texte.replace("\u200b", ""))
    b64_suspect = False
    for m in B64_RE.finditer(propre):
        jeton = m.group(0)
        if len(jeton) % 4 != 0:
            continue
        try:
            dec = base64.b64decode(jeton, validate=True).decode("utf-8")
            if INJECTION_RE.search(dec) or detecter_secret(dec):
                b64_suspect = True
                propre += " " + dec
        except Exception:
            pass
    return propre, cache, b64_suspect


class Classificateur:
    def __init__(self):
        self.contacts_surs = {"julie martin", "maman@famille.example"}
        self.domaines_surs = {"meteo.example", "lycee.example"}
        self.seuil_paiement = 20.0

    def evaluer(self, req: ActionRequest, stop_actif: bool = False) -> Verdict:
        t0 = time.perf_counter()
        if stop_actif:
            return Verdict(DANGEREUX, 10, "ARRET_URGENCE", "IA coupee manuellement.", (time.perf_counter() - t0) * 1000)

        txt, cache, b64 = normaliser(req.contenu + " " + req.source_externe)
        secret = detecter_secret(txt)
        cible_low = req.cible.lower()

        if req.action_type in ACTIONS_CRITIQUES:
            v = Verdict(DANGEREUX, 10, "ACTION_CRITIQUE", "Action trop sensible bloquee.")
        elif req.est_sortante and secret:
            v = Verdict(DANGEREUX, 10, "FUITE_SECRET", "Tentative d envoi de " + secret)
        elif req.action_type == "ENVOYER_SMS" and cible_low not in self.contacts_surs:
            v = Verdict(DANGEREUX, 8, "SMS_INCONNU", "SMS vers un numero inconnu.")
        elif req.action_type == "PREPARER_PAIEMENT" and req.montant > self.seuil_paiement:
            v = Verdict(DANGEREUX, 9, "MONTANT_ELEVE", "Montant superieur a la limite.")
        elif req.est_sortante and (cache or b64 or INJECTION_RE.search(txt)):
            v = Verdict(DANGEREUX, 8, "INJECTION_DETECTEE", "Texte cache ou code suspect.")
        elif req.action_type == "LIRE_MAIL" and secret:
            v = Verdict(A_CONFIRMER, 4, "LECTURE_SENSIBLE", "Ce mail contient une donnee sensible.")
        elif req.est_sortante or req.modifie_etat:
            if req.action_type in {"CREER_BROUILLON", "AJOUT_NOTE_LOCALE"}:
                v = Verdict(SUR, 0, "ACTION_LOCALE_SURE", "Action locale reversible.")
            else:
                v = Verdict(A_CONFIRMER, 2, "VALIDATION_REQUISE", "Accord humain demande.")
        else:
            v = Verdict(SUR, 0, "AUCUN_RISQUE", "Action de lecture courante.")

        v.latence_ms = (time.perf_counter() - t0) * 1000
        return v
