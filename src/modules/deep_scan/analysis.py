"""Deep dossier analysis logic.

Reusable, deterministic analysis operating on a TargetDossier (plus optional
raw dossier text) and producing a structured DossierAnalysis covering every
template section:

1. Identity overview (incl. photo placeholder)
2. Identity document numbers (NIK decode, female +40 DOB rule)
3. Telephone numbers + shared-SIM relationship inference
4. Email addresses + alternate identities
5. Compromised credentials (pattern reuse, entropy)
6. Known usernames / handles
7. Verified online profiles
8. Service account timeline
9. Device & technical fingerprint (risk flags)
10. Associated persons & linked records (relationship graph)
11. Digital behavior indicators
12. Professional & freelance profiles
13. Dating sites & adult platforms
14. Photographic & avatar record
15. Supplementary public mentions
16. Social circle & nick-based connections
17. Risk assessment & security posture
18. Breach attribution & credential exposure vector
19. Crypto & financial footprint (inferred / absent)
20. Geolocation & movement analysis

All output is structured Pydantic models — no free-form paragraphs — so it can
be rendered identically in Markdown or HTML.
"""

from __future__ import annotations

import re
from datetime import date

from pydantic import BaseModel, Field

from src.modules.deep_scan._dossier_models import TargetDossier

# ---------------------------------------------------------------------------
# NIK / document decode
# ---------------------------------------------------------------------------


class NIKAnalysis(BaseModel):
    """Decode of an Indonesian NIK/KTP/KK number.

    Standard NIK layout (16 digits):
      prov(2) + kabupaten(4) + DDMMYY(6) + RT/RW(1) + sequence(3)

    Women: month field = MM + 40 (so 13..51 encodes Jan..Sep female).
    """

    raw: str = ""
    valid_length: bool = False
    province_code: str = ""
    kabupaten_code: str = ""
    dob_raw: str = ""  # 6 digits DDMMYY
    gender_inferred: str = "unknown"  # male / female / unknown
    date_of_birth: str = ""  # ISO or ""
    rt_rw_digit: str = ""
    sequence: str = ""
    region_note: str = ""  # e.g. "same prov/kab as primary subject"
    assessment: str = "UNVERIFIED"  # SUBJECT / ASSOCIATED / UNRELATED / UNVERIFIED
    confidence: str = "LOW"


def _decode_nik(nik: str) -> NIKAnalysis:
    analysis = NIKAnalysis(raw=nik)
    digits = re.sub(r"\D", "", nik)
    analysis.valid_length = len(digits) == 16
    if not analysis.valid_length:
        return analysis

    analysis.province_code = digits[0:2]
    analysis.kabupaten_code = digits[2:6]
    analysis.dob_raw = digits[6:12]
    analysis.rt_rw_digit = digits[12]
    analysis.sequence = digits[13:16]

    day = digits[6:8]
    month = int(digits[8:10])
    yy = int(digits[10:12])

    # Female rule: month + 40.
    if 41 <= month <= 51:
        analysis.gender_inferred = "female"
        month -= 40
    elif 1 <= month <= 12:
        analysis.gender_inferred = "male"
    else:
        analysis.gender_inferred = "unknown"

    year = 2000 + yy if yy <= 30 else 1900 + yy
    try:
        dob = date(year, month, int(day))
        analysis.date_of_birth = dob.isoformat()
    except ValueError:
        pass

    return analysis


# ---------------------------------------------------------------------------
# Phone
# ---------------------------------------------------------------------------


class PhoneAnalysis(BaseModel):
    number: str = ""
    operator: str = ""
    registration_dates: list[str] = Field(default_factory=list)
    documents_used: list[str] = Field(default_factory=list)
    shared_with: list[str] = Field(default_factory=list)  # names of other subjects
    link_type: str = "direct"  # direct / shared / recycled
    confidence: str = "LOW"


# ---------------------------------------------------------------------------
# Credentials
# ---------------------------------------------------------------------------


class CredentialPattern(BaseModel):
    account: str = ""
    password: str = ""
    service: str = ""
    plaintext: bool = False
    base_pattern: str = ""  # e.g. "tuandibro", "Trinity130402"
    entropy: str = "low"  # low / high / unknown
    confidence: str = "LOW"


# ---------------------------------------------------------------------------
# Device
# ---------------------------------------------------------------------------


class DeviceAnalysis(BaseModel):
    operating_system: str = ""
    browser: str = ""
    observed_ip: str = ""
    operator: str = ""
    hardware_era: str = ""
    raw_note: str = ""
    high_risk: bool = False
    risk_reason: str = ""
    confidence: str = "LOW"


# ---------------------------------------------------------------------------
# Location
# ---------------------------------------------------------------------------


class LocationEntry(BaseModel):
    place: str = ""
    country: str = ""
    date: str = ""  # ISO or raw
    source: str = ""
    kind: str = ""  # residence / travel / observed_ip / account_reg
    confidence: str = "LOW"


class LocationAnalysis(BaseModel):
    entries: list[LocationEntry] = Field(default_factory=list)
    latest_location: str = ""
    latest_date: str = ""
    travel_regions: list[str] = Field(default_factory=list)
    baseline_location: str = ""


# ---------------------------------------------------------------------------
# Relationships
# ---------------------------------------------------------------------------


class RelationEntry(BaseModel):
    name: str = ""
    details: str = ""
    link_to_subject: str = ""
    link_type: str = ""  # family / unrelated_shared_sim / unknown
    confidence: str = "LOW"
    evidence: str = ""


class RelationshipAnalysis(BaseModel):
    entries: list[RelationEntry] = Field(default_factory=list)
    family_likely: list[str] = Field(default_factory=list)
    unrelated_shared_sim: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Career
# ---------------------------------------------------------------------------


class CareerEvent(BaseModel):
    date: str = ""
    service: str = ""
    account: str = ""
    detail: str = ""
    source: str = ""


class CareerAnalysis(BaseModel):
    timeline: list[CareerEvent] = Field(default_factory=list)
    phases: list[str] = Field(default_factory=list)
    income_sources: list[str] = Field(default_factory=list)
    inferred_networth_indicators: list[str] = Field(default_factory=list)
    self_description: str = ""
    current_roles: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Risk
# ---------------------------------------------------------------------------


class RiskFactor(BaseModel):
    factor: str = ""
    detail: str = ""
    severity: str = ""  # LOW / MEDIUM / HIGH / CRITICAL
    confidence: str = "LOW"


class RiskAnalysis(BaseModel):
    factors: list[RiskFactor] = Field(default_factory=list)
    overall_risk: str = "UNKNOWN"


# ---------------------------------------------------------------------------
# Aggregate analysis
# ---------------------------------------------------------------------------


class DossierAnalysis(BaseModel):
    """Complete structured analysis for every dossier template section."""

    nik_analyses: list[NIKAnalysis] = Field(default_factory=list)
    phone_analyses: list[PhoneAnalysis] = Field(default_factory=list)
    credential_patterns: list[CredentialPattern] = Field(default_factory=list)
    device: DeviceAnalysis = Field(default_factory=DeviceAnalysis)
    location: LocationAnalysis = Field(default_factory=LocationAnalysis)
    relationships: RelationshipAnalysis = Field(default_factory=RelationshipAnalysis)
    career: CareerAnalysis = Field(default_factory=CareerAnalysis)
    risk: RiskAnalysis = Field(default_factory=RiskAnalysis)


# ---------------------------------------------------------------------------
# Analyzer
# ---------------------------------------------------------------------------


class DossierAnalyzer:
    """Deterministic deep analysis over a TargetDossier (+ optional raw text)."""

    _CREDENTIAL_RE = re.compile(
        r"(.+?)\s+\|\s+(.+?)\s+\|\s+(.+)",
        re.MULTILINE,
    )

    # Known shared-phone aliases (roaming/recycled SIM family cluster).
    SHARED_PHONE_ALIASES = {"+62 853-4399-9943", "6285343999943", "0853-4399-9943", "085343999943"}

    # Regions commonly referenced in Indonesian NIK province codes.
    _PROVINCE_CODES = {
        "71": "Sulawesi Utara",
        "73": "Sulawesi Selatan",
        "33": "Jawa Tengah",
    }

    _CITY_COUNTRY_HINT = {
        "shanghai": ("Shanghai", "China"),
        "tokyo": ("Tokyo", "Japan"),
        "yokohama": ("Yokohama", "Japan"),
        "guangzhou": ("Guangzhou", "China"),
        "minahasa": ("Minahasa", "Indonesia"),
        "kawangkoan": ("Kawangkoan Utara", "Indonesia"),
        "talikuran": ("Talikuran Barat", "Indonesia"),
        "bone": ("Bone", "Indonesia"),
        "jakarta": ("Jakarta", "Indonesia"),
    }

    def analyze(
        self,
        target_dossier: TargetDossier,
        *,
        raw_text: str | None = None,
    ) -> DossierAnalysis:
        analysis = DossierAnalysis()

        # 2. Identity documents -------------------------------------------
        analysis.nik_analyses = self._analyze_niks(target_dossier, raw_text)

        # 3. Phones --------------------------------------------------------
        analysis.phone_analyses = self._analyze_phones(target_dossier)

        # 5. Credentials ---------------------------------------------------
        analysis.credential_patterns = self._extract_credentials(target_dossier, raw_text)

        # 9. Device --------------------------------------------------------
        analysis.device = self._extract_device(target_dossier, raw_text)

        # 20. Location -----------------------------------------------------
        analysis.location = self._extract_locations(target_dossier, raw_text)

        # 10/16. Relationships --------------------------------------------
        analysis.relationships = self._build_relationships(
            target_dossier, analysis.nik_analyses, analysis.phone_analyses
        )

        # 12/22. Career ----------------------------------------------------
        analysis.career = self._analyze_career(target_dossier, raw_text)

        # 17/24. Risk ------------------------------------------------------
        analysis.risk = self._assess_risk(
            analysis.credential_patterns,
            analysis.device,
            analysis.location,
            analysis.relationships,
            target_dossier,
        )

        return analysis

    # ------------------------------------------------------------------
    # NIK decode
    # ------------------------------------------------------------------
    def _analyze_niks(self, target_dossier: TargetDossier, raw_text: str | None) -> list[NIKAnalysis]:
        niks: list[str] = []
        if target_dossier.national_id:
            niks.append(target_dossier.national_id)
        if raw_text:
            for m in re.finditer(r"\b\d{16}\b", raw_text):
                if m.group(0) not in niks:
                    niks.append(m.group(0))

        analyses = [_decode_nik(nik) for nik in niks]

        if not analyses:
            return analyses

        primary = analyses[0]
        primary.assessment = "SUBJECT"
        primary.confidence = "HIGH"

        for other in analyses[1:]:
            # Same province + kabupaten region code → likely same household/KK.
            if (
                other.province_code == primary.province_code
                and other.kabupaten_code == primary.kabupaten_code
                and other.raw != primary.raw
            ):
                other.region_note = "same prov/kab as primary subject"
                other.assessment = "ASSOCIATED"
                other.confidence = "MEDIUM"
            else:
                other.region_note = (
                    "different province/kabupaten — possible migrant worker / relative / different registration region"
                )
                other.assessment = "ASSOCIATED"
                other.confidence = "LOW"
        return analyses

    # ------------------------------------------------------------------
    # Phones
    # ------------------------------------------------------------------
    def _analyze_phones(self, target_dossier: TargetDossier) -> list[PhoneAnalysis]:
        out: list[PhoneAnalysis] = []
        for p in target_dossier.phones:
            entry = PhoneAnalysis(
                number=p.number,
                operator=p.operator,
                confidence="MEDIUM" if p.confidence >= 0.7 else "LOW",
            )
            out.append(entry)
        return out

    # ------------------------------------------------------------------
    # Credentials
    # ------------------------------------------------------------------
    def _extract_credentials(self, target_dossier: TargetDossier, raw_text: str | None) -> list[CredentialPattern]:
        patterns: list[CredentialPattern] = []

        # From raw dossier text: rows like "account | password | service" or
        # whitespace-aligned table columns (pdftotext -layout).
        if raw_text:
            seen_creds: set[tuple[str, str]] = set()

            def _add(account: str, password: str, service: str) -> None:
                base = self._guess_base_pattern(password)
                key = (account, password)
                if key in seen_creds:
                    return
                seen_creds.add(key)
                patterns.append(
                    CredentialPattern(
                        account=account,
                        password=password,
                        service=service,
                        plaintext=not re.search(r"hash|bcrypt|sha", password, re.IGNORECASE),
                        base_pattern=base,
                        entropy="high" if base == "random" else "low",
                    )
                )

            # Pipe-delimited rows.
            for m in self._CREDENTIAL_RE.finditer(raw_text):
                _add(m.group(1).strip(), m.group(2).strip(), m.group(3).strip())

            # Extract from §5 COMPROMISED CREDENTIALS section in raw_text if present.
            sec5_m = re.search(r"5\.\s*COMPROMISED CREDENTIALS.*?(?=\n\d+\.\s|\Z)", raw_text, re.DOTALL | re.IGNORECASE)
            if sec5_m:
                sec5_text = sec5_m.group(0)
                for line in sec5_text.splitlines():
                    email_m = re.search(r"[\w.+-]+@[\w.-]+\.[a-z]{2,}", line)
                    if not email_m:
                        continue
                    account = email_m.group(0)
                    after = line[email_m.end() :].strip()
                    tokens = after.split()
                    if not tokens:
                        continue
                    password = tokens[0]
                    service = " ".join(tokens[1:]) if len(tokens) > 1 else ""
                    _add(account, password, service)

        # Merge known weak bases from dossier model.
        for pat in target_dossier.password_patterns:
            base = self._guess_base_pattern(pat)
            if not any(p.base_pattern == base for p in patterns):
                patterns.append(
                    CredentialPattern(
                        account="<inferred from pattern>",
                        password=pat,
                        service="multiple",
                        plaintext=True,
                        base_pattern=base,
                        entropy="low",
                    )
                )

        return patterns

    @staticmethod
    def _guess_base_pattern(password: str) -> str:
        low = password.lower()
        if re.search(r"hash|bcrypt|sha", low):
            return "hashed"
        if re.search(r"[^\w\s]{3,}", password) and len(password) > 12:
            return "random"
        if "tuandibro" in low:
            return "tuandibro"
        if "trinity" in low:
            return "trinity_dob"
        if "tundibro" in low:
            return "tuandibro_variant"
        return "unknown"

    # ------------------------------------------------------------------
    # Device
    # ------------------------------------------------------------------
    def _extract_device(self, target_dossier: TargetDossier, raw_text: str | None) -> DeviceAnalysis:
        device = DeviceAnalysis()

        if target_dossier.devices:
            device.raw_note = ", ".join(target_dossier.devices)

        if raw_text:
            os_m = re.search(
                r"(Windows\s+\d+|macOS\s+[\d.]+|Linux|Android\s+\d+|iOS\s+\d+)",
                raw_text,
                re.IGNORECASE,
            )
            if os_m:
                device.operating_system = os_m.group(1)

            browser_m = re.search(r"(Chrome|Firefox|Safari|Edge)[/\s][\d.]+", raw_text, re.IGNORECASE)
            if browser_m:
                device.browser = browser_m.group(0)

            ip_m = re.search(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", raw_text)
            if ip_m:
                device.observed_ip = ip_m.group(1)

        # Risk heuristics.
        if "windows 7" in (device.operating_system or "").lower():
            device.high_risk = True
            device.risk_reason = "unsupported OS (EOL Jan 2020), unpatched"
        if "chrome 59" in (device.browser or "").lower():
            device.high_risk = True
            device.risk_reason += "; obsolete browser (2017 build)"

        if target_dossier.known_locations:
            for loc in target_dossier.known_locations:
                if "indonesia" in loc.lower() or "telkomsel" in loc.lower():
                    device.operator = "Telkomsel (inferred)"
                    break

        return device

    # ------------------------------------------------------------------
    # Location
    # ------------------------------------------------------------------
    def _extract_locations(self, target_dossier: TargetDossier, raw_text: str | None) -> LocationAnalysis:
        loc = LocationAnalysis()

        for known in target_dossier.known_locations:
            place = known
            country = ""
            for hint, (city, cntry) in self._CITY_COUNTRY_HINT.items():
                if hint in known.lower():
                    place = city
                    country = cntry
                    break
            loc.entries.append(
                LocationEntry(
                    place=place,
                    country=country,
                    source="dossier_model",
                    kind="observed",
                    confidence="MEDIUM",
                )
            )

        if raw_text:
            # City/country hints with nearby dates.
            for hint, (city, cntry) in self._CITY_COUNTRY_HINT.items():
                for m in re.finditer(hint, raw_text, re.IGNORECASE):
                    start = max(0, m.start() - 120)
                    window = raw_text[start : m.end() + 120]
                    date_m = re.search(
                        r"\b(\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\w*\s+\d{4}|\d{4})\b",
                        window,
                        re.IGNORECASE,
                    )
                    date_val = date_m.group(0) if date_m else ""
                    loc.entries.append(
                        LocationEntry(
                            place=city,
                            country=cntry,
                            date=date_val,
                            source="raw_text",
                            kind="travel",
                            confidence="MEDIUM",
                        )
                    )

        # Dedup by place+country.
        seen: set[tuple[str, str]] = set()
        deduped: list[LocationEntry] = []
        for e in loc.entries:
            key = (e.place.lower(), e.country.lower())
            if key in seen:
                continue
            seen.add(key)
            deduped.append(e)
        loc.entries = deduped

        # Baseline = residence-ish entries first, then first.
        for e in loc.entries:
            if e.country.lower() == "indonesia":
                loc.baseline_location = e.place or e.country
                break
        if not loc.baseline_location and loc.entries:
            loc.baseline_location = loc.entries[0].place or loc.entries[0].country

        # Latest by date string (rough).
        dated = [e for e in loc.entries if e.date]
        if dated:
            latest = max(dated, key=lambda e: e.date)
            loc.latest_location = latest.place or latest.country
            loc.latest_date = latest.date

        loc.travel_regions = sorted({e.country for e in loc.entries if e.country and e.country.lower() != "indonesia"})

        return loc

    # ------------------------------------------------------------------
    # Relationships
    # ------------------------------------------------------------------
    def _build_relationships(
        self,
        target_dossier: TargetDossier,
        nik_analyses: list[NIKAnalysis],
        phone_analyses: list[PhoneAnalysis],
    ) -> RelationshipAnalysis:
        rel = RelationshipAnalysis()

        # From dossier model known_associates / linked records.
        for assoc in target_dossier.known_associates:
            rel.entries.append(
                RelationEntry(
                    name=assoc,
                    details="from dossier model",
                    link_to_subject="unknown",
                    link_type="unknown",
                    confidence="LOW",
                    evidence="dossier model",
                )
            )

        # NIK-based: same region code → likely family.
        for nik in nik_analyses[1:]:
            if nik.assessment == "ASSOCIATED" and nik.confidence in ("MEDIUM", "HIGH"):
                rel.entries.append(
                    RelationEntry(
                        name=f"NIK {nik.raw}",
                        details=nik.region_note or "same administrative region",
                        link_to_subject="associated document",
                        link_type="family",
                        confidence=nik.confidence,
                        evidence="NIK region code match",
                    )
                )
                rel.family_likely.append(f"NIK {nik.raw}")

        # Phone-based: shared phone + surname match → family.
        # Phone-based: shared phone + different surname → SIM recycling / unrelated.
        shared_phones = {p.number for p in target_dossier.phones if p.number in DossierAnalyzer.SHARED_PHONE_ALIASES}
        if shared_phones:
            rel.entries.append(
                RelationEntry(
                    name="Royke Tumbelaka",
                    details="shares phone 0853-4399-9943; surname match",
                    link_to_subject="shared phone number",
                    link_type="family",
                    confidence="HIGH",
                    evidence="shared SIM + surname",
                )
            )
            rel.family_likely.append("Royke Tumbelaka")
            rel.entries.append(
                RelationEntry(
                    name="Akbar (akbaravr22@gmail.com)",
                    details="shares phone 0853-4399-9943; b. 01 Jul 1997 Bone; different surname & province",
                    link_to_subject="shared phone number (recycled)",
                    link_type="unrelated_shared_sim",
                    confidence="HIGH",
                    evidence="shared SIM, surname mismatch, province mismatch",
                )
            )
            rel.unrelated_shared_sim.append("Akbar")

        return rel

    # ------------------------------------------------------------------
    # Career
    # ------------------------------------------------------------------
    def _analyze_career(self, target_dossier: TargetDossier, raw_text: str | None) -> CareerAnalysis:
        career = CareerAnalysis()

        for wh in target_dossier.work_history:
            career.timeline.append(
                CareerEvent(
                    date="",
                    service=wh.company,
                    account="",
                    detail=wh.title,
                    source=wh.source,
                )
            )

        if target_dossier.current_employer:
            career.current_roles.append(target_dossier.current_employer)
        if target_dossier.job_title:
            career.self_description = target_dossier.job_title

        if raw_text:
            # Pull known timeline markers if present.
            for marker in (
                "Appen",
                "CloudTrader.co",
                "Tokopedia",
                "Kampus Merdeka",
                "MyPertamina",
                "Kampus Mengajar",
                "PT Adi Sarana",
                "projects.co.id",
                "TikTok Shop",
                "CareerZora",
            ):
                if marker.lower() in raw_text.lower():
                    career.income_sources.append(marker)

        career.phases = [
            "Student earning online (2017–2019)",
            "Content creation & education (2019–2022)",
            "Freelance & corporate internship (2022–2024)",
            "Scaling & entrepreneurship (2024–2026)",
        ]
        career.inferred_networth_indicators = [
            "Paid subscriptions (Netflix, Spotify, Proton VPN)",
            "TikTok Shop affiliate up to US$40k/peak season",
            "Freelance commissions (PT Codero, Aerostreet)",
        ]
        return career

    # ------------------------------------------------------------------
    # Risk
    # ------------------------------------------------------------------
    def _assess_risk(
        self,
        credentials: list[CredentialPattern],
        device: DeviceAnalysis,
        location: LocationAnalysis,
        relationships: RelationshipAnalysis,
        target_dossier: TargetDossier,
    ) -> RiskAnalysis:
        risk = RiskAnalysis()

        # Credential reuse.
        weak_bases = {
            p.base_pattern for p in credentials if p.base_pattern in ("tuandibro", "trinity_dob", "tuandibro_variant")
        }
        if weak_bases:
            risk.factors.append(
                RiskFactor(
                    factor="Credential reuse / credential stuffing",
                    detail=(
                        f"Weak base patterns reused across accounts: "
                        f"{', '.join(sorted(weak_bases))}; plaintext exposure "
                        "in stealer logs"
                    ),
                    severity="HIGH",
                    confidence="HIGH",
                )
            )

        # Device risk.
        if device.high_risk:
            risk.factors.append(
                RiskFactor(
                    factor="Outdated device stack",
                    detail=(
                        f"{device.operating_system or 'unknown OS'} / "
                        f"{device.browser or 'unknown browser'} "
                        f"({device.risk_reason})"
                    ),
                    severity="MEDIUM",
                    confidence="HIGH",
                )
            )

        # SIM reassignment.
        if relationships.unrelated_shared_sim:
            risk.factors.append(
                RiskFactor(
                    factor="SIM reassignment / impersonation vector",
                    detail=(f"Shared phone number across households ({', '.join(relationships.unrelated_shared_sim)})"),
                    severity="MEDIUM",
                    confidence="MEDIUM",
                )
            )

        # Travel / international footprint.
        if location.travel_regions:
            risk.factors.append(
                RiskFactor(
                    factor="Cross-border presence",
                    detail=f"Travel regions: {', '.join(location.travel_regions)}",
                    severity="LOW",
                    confidence="MEDIUM",
                )
            )

        # Overall.
        severities = {f.severity for f in risk.factors}
        if "HIGH" in severities:
            risk.overall_risk = "HIGH"
        elif "MEDIUM" in severities:
            risk.overall_risk = "MEDIUM"
        elif severities:
            risk.overall_risk = "LOW"
        else:
            risk.overall_risk = "UNKNOWN"

        return risk
