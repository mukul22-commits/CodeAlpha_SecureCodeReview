"""Official FIRST CVSS v4.0 vector validator, MacroVector lookup, and score calculator."""

from __future__ import annotations

import re
from dataclasses import dataclass

# Official FIRST CVSS v4.0 regex matching Table 23 metric ordering and allowed values
CVSS4_RE = re.compile(
    r"^CVSS:4\.0"
    r"(/AV:[NALP])(/AC:[LH])(/AT:[NP])(/PR:[NLH])(/UI:[NPA])"
    r"(/VC:[HLN])(/VI:[HLN])(/VA:[HLN])(/SC:[HLN])(/SI:[HLN])(/SA:[HLN])"
    r"(/E:[XAPU])?"
    r"(/CR:[XHML])?(/IR:[XHML])?(/AR:[XHML])?"
    r"(/MAV:[XNALP])?(/MAC:[XLH])?(/MAT:[XNP])?(/MPR:[XNLH])?(/MUI:[XNPA])?"
    r"(/MVC:[XNLH])?(/MVI:[XNLH])?(/MVA:[XNLH])?(/MSC:[XNLH])?(/MSI:[XNLHS])?(/MSA:[XNLHS])?"
    r"(/S:[XNP])?(/AU:[XNY])?(/R:[XAUI])?(/V:[XDC])?(/RE:[XLMH])?(/U:(?:X|Clear|Green|Amber|Red))?$"
)

BASE_ORDER = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"]

TABLE_23_ORDER: list[str] = [
    "AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA",
    "E",
    "CR", "IR", "AR", "MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA",
    "S", "AU", "R", "V", "RE", "U",
]

SEV_IDX: dict[str, list[str]] = {
    "AV": ["N", "A", "L", "P"],
    "AC": ["L", "H"],
    "AT": ["N", "P"],
    "PR": ["N", "L", "H"],
    "UI": ["N", "P", "A"],
    "VC": ["H", "L", "N"],
    "VI": ["H", "L", "N"],
    "VA": ["H", "L", "N"],
    "SC": ["H", "L", "N"],
    "SI": ["S", "H", "L", "N"],
    "SA": ["S", "H", "L", "N"],
    "E": ["A", "P", "U"],
    "CR": ["H", "M", "L"],
    "IR": ["H", "M", "L"],
    "AR": ["H", "M", "L"],
}

HIGHEST_SEVERITY_VECTORS: dict = {
    1: {
        0: ["AV:N/PR:N/UI:N"],
        1: ["AV:A/PR:N/UI:N", "AV:N/PR:L/UI:N", "AV:N/PR:N/UI:P"],
        2: ["AV:P/PR:N/UI:N", "AV:A/PR:L/UI:P"],
    },
    2: {
        0: ["AC:L/AT:N"],
        1: ["AC:H/AT:N", "AC:L/AT:P"],
    },
    3: {
        0: {
            0: ["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H"],
            1: ["VC:H/VI:H/VA:L/CR:M/IR:M/AR:H", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M"],
        },
        1: {
            0: ["VC:L/VI:H/VA:H/CR:H/IR:H/AR:H", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H"],
            1: [
                "VC:L/VI:H/VA:L/CR:H/IR:M/AR:H",
                "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M",
                "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M",
                "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H",
                "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M",
            ],
        },
        2: {
            1: ["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H"],
        },
    },
    4: {
        0: ["SC:H/SI:S/SA:S"],
        1: ["SC:H/SI:H/SA:H"],
        2: ["SC:L/SI:L/SA:L"],
    },
}

DEPTH: dict = {
    1: {0: 0, 1: 3, 2: 4},
    2: {0: 0, 1: 1},
    3: {0: {0: 6, 1: 5}, 1: {0: 7, 1: 7}, 2: {1: 9}},
    4: {0: 5, 1: 4, 2: 3},
    5: {0: 1, 1: 1, 2: 1},
}

# Official FIRST CVSS v4.0 MacroVector lookup table (270 MacroVectors)
MACROVECTOR_SCORES: dict[str, float] = {
    "000000": 10.0, "000001": 9.9, "000010": 9.8, "000011": 9.5, "000020": 9.5, "000021": 9.2,
    "000100": 10.0, "000101": 9.6, "000110": 9.3, "000111": 8.7, "000120": 9.1, "000121": 8.1,
    "000200": 9.3, "000201": 9.0, "000210": 8.9, "000211": 8.0, "000220": 8.1, "000221": 6.8,
    "001000": 9.8, "001001": 9.5, "001010": 9.5, "001011": 9.2, "001020": 9.0, "001021": 8.4,
    "001100": 9.3, "001101": 9.2, "001110": 8.9, "001111": 8.1, "001120": 8.1, "001121": 6.5,
    "001200": 8.8, "001201": 8.0, "001210": 7.8, "001211": 7.0, "001220": 6.9, "001221": 4.8,
    "002001": 9.2, "002011": 8.2, "002021": 7.2, "002101": 7.9, "002111": 6.9, "002121": 5.0,
    "002201": 6.9, "002211": 5.5, "002221": 2.7,
    "010000": 9.9, "010001": 9.7, "010010": 9.5, "010011": 9.2, "010020": 9.2, "010021": 8.5,
    "010100": 9.5, "010101": 9.1, "010110": 9.0, "010111": 8.3, "010120": 8.4, "010121": 7.1,
    "010200": 9.2, "010201": 8.1, "010210": 8.2, "010211": 7.1, "010220": 7.2, "010221": 5.3,
    "011000": 9.5, "011001": 9.3, "011010": 9.2, "011011": 8.5, "011020": 8.5, "011021": 7.3,
    "011100": 9.2, "011101": 8.2, "011110": 8.0, "011111": 7.2, "011120": 7.0, "011121": 5.9,
    "011200": 8.4, "011201": 7.0, "011210": 7.1, "011211": 5.2, "011220": 5.0, "011221": 3.0,
    "012001": 8.6, "012011": 7.5, "012021": 5.2, "012101": 7.1, "012111": 5.2, "012121": 2.9,
    "012201": 6.3, "012211": 2.9, "012221": 1.7,
    "100000": 9.8, "100001": 9.5, "100010": 9.4, "100011": 8.7, "100020": 9.1, "100021": 8.1,
    "100100": 9.4, "100101": 8.9, "100110": 8.6, "100111": 7.4, "100120": 7.7, "100121": 6.4,
    "100200": 8.7, "100201": 7.5, "100210": 7.4, "100211": 6.3, "100220": 6.3, "100221": 4.9,
    "101000": 9.4, "101001": 8.9, "101010": 8.8, "101011": 7.7, "101020": 7.6, "101021": 6.7,
    "101100": 8.6, "101101": 7.6, "101110": 7.4, "101111": 5.8, "101120": 5.9, "101121": 5.0,
    "101200": 7.2, "101201": 5.7, "101210": 5.7, "101211": 5.2, "101220": 5.2, "101221": 2.5,
    "102001": 8.3, "102011": 7.0, "102021": 5.4, "102101": 6.5, "102111": 5.8, "102121": 2.6,
    "102201": 5.3, "102211": 2.1, "102221": 1.3,
    "110000": 9.5, "110001": 9.0, "110010": 8.8, "110011": 7.6, "110020": 7.6, "110021": 7.0,
    "110100": 9.0, "110101": 7.7, "110110": 7.5, "110111": 6.2, "110120": 6.1, "110121": 5.3,
    "110200": 7.7, "110201": 6.6, "110210": 6.8, "110211": 5.9, "110220": 5.2, "110221": 3.0,
    "111000": 8.9, "111001": 7.8, "111010": 7.6, "111011": 6.7, "111020": 6.2, "111021": 5.8,
    "111100": 7.4, "111101": 5.9, "111110": 5.7, "111111": 5.7, "111120": 4.7, "111121": 2.3,
    "111200": 6.1, "111201": 5.2, "111210": 5.7, "111211": 2.9, "111220": 2.4, "111221": 1.6,
    "112001": 7.1, "112011": 5.9, "112021": 3.0, "112101": 5.8, "112111": 2.6, "112121": 1.5,
    "112201": 2.3, "112211": 1.3, "112221": 0.6,
    "200000": 9.3, "200001": 8.7, "200010": 8.6, "200011": 7.2, "200020": 7.5, "200021": 5.8,
    "200100": 8.6, "200101": 7.4, "200110": 7.4, "200111": 6.1, "200120": 5.6, "200121": 3.4,
    "200200": 7.0, "200201": 5.4, "200210": 5.2, "200211": 4.0, "200220": 4.0, "200221": 2.2,
    "201000": 8.5, "201001": 7.5, "201010": 7.4, "201011": 5.5, "201020": 6.2, "201021": 5.1,
    "201100": 7.2, "201101": 5.7, "201110": 5.5, "201111": 4.1, "201120": 4.6, "201121": 1.9,
    "201200": 5.3, "201201": 3.6, "201210": 3.4, "201211": 1.9, "201220": 1.9, "201221": 0.8,
    "202001": 6.4, "202011": 5.1, "202021": 2.0, "202101": 4.7, "202111": 2.1, "202121": 1.1,
    "202201": 2.4, "202211": 0.9, "202221": 0.4,
    "210000": 8.8, "210001": 7.5, "210010": 7.3, "210011": 5.3, "210020": 6.0, "210021": 5.0,
    "210100": 7.3, "210101": 5.5, "210110": 5.9, "210111": 4.0, "210120": 4.1, "210121": 2.0,
    "210200": 5.4, "210201": 4.3, "210210": 4.5, "210211": 2.2, "210220": 2.0, "210221": 1.1,
    "211000": 7.5, "211001": 5.5, "211010": 5.8, "211011": 4.5, "211020": 4.0, "211021": 2.1,
    "211100": 6.1, "211101": 5.1, "211110": 4.8, "211111": 1.8, "211120": 2.0, "211121": 0.9,
    "211200": 4.6, "211201": 1.8, "211210": 1.7, "211211": 0.7, "211220": 0.8, "211221": 0.2,
    "212001": 5.3, "212011": 2.4, "212021": 1.4, "212101": 2.4, "212111": 1.2, "212121": 0.5,
    "212201": 1.0, "212211": 0.3, "212221": 0.1,
}


@dataclass(frozen=True)
class CVSS4Result:
    version: str
    vector: str
    score: float
    severity: str
    nomenclature: str
    macrovector: str
    rationale: str
    metrics: dict[str, str]


def parse_cvss4_vector(vector: str) -> dict[str, str]:
    if not isinstance(vector, str):
        raise ValueError("CVSS 4.0 vector must be a string")
    clean = vector.strip()
    if not clean.startswith("CVSS:4.0/"):
        raise ValueError("CVSS 4.0 vector must start with 'CVSS:4.0/'")
    if len(clean) > 300 or not CVSS4_RE.match(clean):
        raise ValueError("Invalid CVSS 4.0 vector syntax, metric order, or value")

    defaults: dict[str, str] = {
        "E": "X",
        "CR": "X", "IR": "X", "AR": "X",
        "MAV": "X", "MAC": "X", "MAT": "X", "MPR": "X", "MUI": "X",
        "MVC": "X", "MVI": "X", "MVA": "X", "MSC": "X", "MSI": "X", "MSA": "X",
        "S": "X", "AU": "X", "R": "X", "V": "X", "RE": "X", "U": "X",
    }
    for segment in clean.split("/")[1:]:
        key, val = segment.split(":", 1)
        defaults[key] = val
    return defaults


def score_to_severity(score: float) -> str:
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0.0:
        return "Low"
    return "Informational"


def _effective_metric(metrics: dict[str, str], name: str) -> str:
    if name in BASE_ORDER:
        mod = metrics.get("M" + name, "X")
        if mod != "X":
            return mod
        return metrics[name]
    val = metrics.get(name, "X")
    if val != "X":
        return val
    if name in ("CR", "IR", "AR"):
        return "H"
    if name == "E":
        return "A"
    return val


def _compute_macrovector(metrics: dict[str, str]) -> str:
    av = _effective_metric(metrics, "AV")
    ac = _effective_metric(metrics, "AC")
    at = _effective_metric(metrics, "AT")
    pr = _effective_metric(metrics, "PR")
    ui = _effective_metric(metrics, "UI")
    vc = _effective_metric(metrics, "VC")
    vi = _effective_metric(metrics, "VI")
    va = _effective_metric(metrics, "VA")
    sc = _effective_metric(metrics, "SC")
    si = _effective_metric(metrics, "SI")
    sa = _effective_metric(metrics, "SA")
    e = _effective_metric(metrics, "E")
    cr = _effective_metric(metrics, "CR")
    ir = _effective_metric(metrics, "IR")
    ar = _effective_metric(metrics, "AR")

    # EQ1
    if av == "N" and pr == "N" and ui == "N":
        eq1 = "0"
    elif (av == "N" or pr == "N" or ui == "N") and not (av == "N" and pr == "N" and ui == "N") and av != "P":
        eq1 = "1"
    else:
        eq1 = "2"

    # EQ2
    eq2 = "0" if (ac == "L" and at == "N") else "1"

    # EQ3
    if vc == "H" and vi == "H":
        eq3 = "0"
    elif vc == "H" or vi == "H" or va == "H":
        eq3 = "1"
    else:
        eq3 = "2"

    # EQ4
    if si == "S" or sa == "S":
        eq4 = "0"
    elif sc == "H" or si == "H" or sa == "H":
        eq4 = "1"
    else:
        eq4 = "2"

    # EQ5
    eq5 = "0" if e in ("A", "X") else ("1" if e == "P" else "2")

    # EQ6
    crh = cr in ("H", "X")
    irh = ir in ("H", "X")
    arh = ar in ("H", "X")
    eq6 = "0" if ((crh and vc == "H") or (irh and vi == "H") or (arh and va == "H")) else "1"

    return f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6}"


def _extract_partial(partial: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in partial.split("/"):
        k, v = item.split(":", 1)
        out[k] = v
    return out


def _severity_distance(metric: str, vec_val: str, max_val: str) -> int:
    values = SEV_IDX[metric]
    return values.index(vec_val) - values.index(max_val)


def _nomenclature(metrics: dict[str, str]) -> str:
    has_t = metrics.get("E", "X") != "X"
    has_e = any(
        metrics.get(k, "X") != "X"
        for k in ("CR", "IR", "AR", "MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA")
    )
    if has_t and has_e:
        return "CVSS-BTE"
    if has_t:
        return "CVSS-BT"
    if has_e:
        return "CVSS-BE"
    return "CVSS-B"


def evaluate_cvss4(vector: str, rationale: str = "") -> CVSS4Result:
    clean_vector = vector.strip()
    metrics = parse_cvss4_vector(clean_vector)
    nom = _nomenclature(metrics)

    # Zero impact across all vulnerable and subsequent impact axes -> 0.0
    if all(_effective_metric(metrics, m) == "N" for m in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return CVSS4Result(
            version="4.0",
            vector=clean_vector,
            score=0.0,
            severity="Informational",
            nomenclature=nom,
            macrovector="NONE",
            rationale=rationale.strip() or "No vulnerable or subsequent system impact declared in effective metrics.",
            metrics=metrics,
        )

    mv = _compute_macrovector(metrics)
    eq1, eq2, eq3, eq4, eq5, eq6 = (int(ch) for ch in mv)
    eqsv = MACROVECTOR_SCORES[mv]

    lower = 0
    eq1nlm = MACROVECTOR_SCORES.get(f"{eq1 + 1}{eq2}{eq3}{eq4}{eq5}{eq6}") if eq1 < 2 else None
    if eq1nlm is not None:
        lower += 1
    eq2nlm = MACROVECTOR_SCORES.get(f"{eq1}{eq2 + 1}{eq3}{eq4}{eq5}{eq6}") if eq2 < 1 else None
    if eq2nlm is not None:
        lower += 1
    eq4nlm = MACROVECTOR_SCORES.get(f"{eq1}{eq2}{eq3}{eq4 + 1}{eq5}{eq6}") if eq4 < 2 else None
    if eq4nlm is not None:
        lower += 1
    eq5nlm = MACROVECTOR_SCORES.get(f"{eq1}{eq2}{eq3}{eq4}{eq5 + 1}{eq6}") if eq5 < 2 else None
    if eq5nlm is not None:
        lower += 1

    eq3eq6nlm: float | None = None
    if eq3 == 1 and eq6 == 1:
        eq3eq6nlm = MACROVECTOR_SCORES.get(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")
        lower += 1
    elif eq3 == 0 and eq6 == 1:
        eq3eq6nlm = MACROVECTOR_SCORES.get(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")
        lower += 1
    elif eq3 == 1 and eq6 == 0:
        eq3eq6nlm = MACROVECTOR_SCORES.get(f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}")
        lower += 1
    elif eq3 == 0 and eq6 == 0:
        cand_a = MACROVECTOR_SCORES[f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}"]
        cand_b = MACROVECTOR_SCORES[f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}"]
        eq3eq6nlm = max(cand_a, cand_b)
        lower += 1

    eq1msd = abs(eq1nlm - eqsv) if eq1nlm is not None else 0.0
    eq2msd = abs(eq2nlm - eqsv) if eq2nlm is not None else 0.0
    eq3eq6msd = abs(eq3eq6nlm - eqsv) if eq3eq6nlm is not None else 0.0
    eq4msd = abs(eq4nlm - eqsv) if eq4nlm is not None else 0.0
    eq5msd = abs(eq5nlm - eqsv) if eq5nlm is not None else 0.0

    eq1svdst = eq2svdst = eq3eq6svdst = eq4svdst = eq5svdst = 0
    found = False
    for eq1mx in HIGHEST_SEVERITY_VECTORS[1][eq1]:
        if found:
            break
        for eq2mx in HIGHEST_SEVERITY_VECTORS[2][eq2]:
            if found:
                break
            for eq3eq6mx in HIGHEST_SEVERITY_VECTORS[3][eq3][eq6]:
                if found:
                    break
                for eq4mx in HIGHEST_SEVERITY_VECTORS[4][eq4]:
                    p = _extract_partial("/".join((eq1mx, eq2mx, eq3eq6mx, eq4mx)))
                    dists = {
                        "AV": _severity_distance("AV", _effective_metric(metrics, "AV"), p["AV"]),
                        "PR": _severity_distance("PR", _effective_metric(metrics, "PR"), p["PR"]),
                        "UI": _severity_distance("UI", _effective_metric(metrics, "UI"), p["UI"]),
                        "AC": _severity_distance("AC", _effective_metric(metrics, "AC"), p["AC"]),
                        "AT": _severity_distance("AT", _effective_metric(metrics, "AT"), p["AT"]),
                        "VC": _severity_distance("VC", _effective_metric(metrics, "VC"), p["VC"]),
                        "VI": _severity_distance("VI", _effective_metric(metrics, "VI"), p["VI"]),
                        "VA": _severity_distance("VA", _effective_metric(metrics, "VA"), p["VA"]),
                        "SC": _severity_distance("SC", _effective_metric(metrics, "SC"), p["SC"]),
                        "SI": _severity_distance("SI", _effective_metric(metrics, "SI"), p["SI"]),
                        "SA": _severity_distance("SA", _effective_metric(metrics, "SA"), p["SA"]),
                        "CR": _severity_distance("CR", _effective_metric(metrics, "CR"), p["CR"]),
                        "IR": _severity_distance("IR", _effective_metric(metrics, "IR"), p["IR"]),
                        "AR": _severity_distance("AR", _effective_metric(metrics, "AR"), p["AR"]),
                    }
                    if any(v < 0 for v in dists.values()):
                        continue
                    eq1svdst = dists["AV"] + dists["PR"] + dists["UI"]
                    eq2svdst = dists["AC"] + dists["AT"]
                    eq3eq6svdst = dists["VC"] + dists["VI"] + dists["VA"] + dists["CR"] + dists["IR"] + dists["AR"]
                    eq4svdst = dists["SC"] + dists["SI"] + dists["SA"]
                    eq5svdst = 0
                    found = True
                    break

    eq1msd *= eq1svdst / (DEPTH[1][eq1] + 1)
    eq2msd *= eq2svdst / (DEPTH[2][eq2] + 1)
    eq3eq6msd *= eq3eq6svdst / (DEPTH[3][eq3][eq6] + 1)
    eq4msd *= eq4svdst / (DEPTH[4][eq4] + 1)
    eq5msd *= eq5svdst / (DEPTH[5][eq5] + 1)

    mean = ((eq1msd + eq2msd + eq3eq6msd + eq4msd + eq5msd) / lower) if lower != 0 else 0.0
    # FIRST JS rounding: Math.round((eqsv - mean) * 10) / 10 (half-away-from-zero for positive numbers)
    raw_tenths = (eqsv - mean) * 10.0
    score = int(raw_tenths + 0.5) / 10.0
    score = max(0.0, min(10.0, score))
    severity = score_to_severity(score)

    auto_rationale = (
        rationale.strip()
        or f"Computed per FIRST CVSS v4.0 ({nom}, MacroVector {mv}): "
        f"AV:{metrics['AV']}/AC:{metrics['AC']}/AT:{metrics['AT']}/PR:{metrics['PR']}/UI:{metrics['UI']} "
        f"VC:{metrics['VC']}/VI:{metrics['VI']}/VA:{metrics['VA']} SC:{metrics['SC']}/SI:{metrics['SI']}/SA:{metrics['SA']}."
    )

    return CVSS4Result(
        version="4.0",
        vector=clean_vector,
        score=score,
        severity=severity,
        nomenclature=nom,
        macrovector=mv,
        rationale=auto_rationale,
        metrics=metrics,
    )
