def analyze_behavior(features):
    results = []

    for item in features:
        login = item.get("login_attempts", 0)
        probes = item.get("sensitive_probes", 0)
        paths = item.get("unique_paths", 0)
        methods = item.get("unique_methods", 0)
        rate = item.get("requests_per_minute", 0)

        indicators = []
        score = 0

        if login >= 5:
            indicators.append("HIGH_LOGIN_ACTIVITY")
            score += 2

        if probes >= 3:
            indicators.append("SENSITIVE_PATH_ENUMERATION")
            score += 2

        if paths >= 5:
            indicators.append("HIGH_PATH_DIVERSITY")
            score += 1

        if methods >= 3:
            indicators.append("MULTIPLE_HTTP_METHODS")
            score += 1

        if rate >= 10:
            indicators.append("HIGH_REQUEST_RATE")
            score += 1

        if login >= 5 and probes >= 3:
            label = "COMBINED_ATTACK_PATTERN"
        elif login >= 5:
            label = "BRUTE_FORCE_LIKE_PATTERN"
        elif probes >= 3:
            label = "RECONNAISSANCE_LIKE_PATTERN"
        elif score > 0:
            label = "SUSPICIOUS_ACTIVITY"
        else:
            label = "LOW_OR_NORMAL_ACTIVITY"

        results.append({
            "source_ip": item.get("source_ip"),
            "window_start": item.get("window_start"),
            "behavior_label": label,
            "behavior_score": score,
            "indicators": indicators,
            "features": item,
        })

    return results
