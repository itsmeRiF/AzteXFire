from difflib import SequenceMatcher
import re

CONFUSABLES = str.maketrans({"0":"o", "1":"l", "3":"e", "5":"s", "7":"t", "@":"a", "$":"s"})

def compact(value):
    return re.sub(r"[^a-z0-9]", "", value.lower())

def classify(domain, brand):
    labels = domain.lower().split(".")[:-1]
    normalized_brand = compact(brand)
    if not normalized_brand:
        return None
    label_compacts = [compact(x) for x in labels]
    if normalized_brand in label_compacts:
        return "exact"
    if any(normalized_brand in label for label in label_compacts):
        return "substring"
    # Catch common digit substitutions and close label-level variants.
    normalized_domain = compact("".join(labels))
    substituted = normalized_domain.translate(CONFUSABLES)
    if normalized_brand in substituted:
        return "typosquatting"
    best = max((SequenceMatcher(None, normalized_brand, label).ratio()
                for label in label_compacts if label), default=0)
    if best >= 0.82 and abs(len(normalized_brand) - max(map(len, label_compacts), default=0)) <= 2:
        return "typosquatting"
    return None

def match_domains(domains, brands):
    matches = []
    for domain in domains:
        for brand in brands:
            kind = classify(domain, brand)
            if kind:
                matches.append((domain, brand, kind))
                break
    return matches
