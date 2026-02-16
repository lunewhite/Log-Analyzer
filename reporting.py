def filter_report_by_severity(report, min_severity):
    levels = {"low": 1, "medium": 2, "high": 3}
    threshold = levels[min_severity]

    filtered = {
        "failed_login_bursts": [],
        "ip_anomalies": [],
        "repeated_access_patterns": [],
    }

    for key in filtered:
        filtered[key] = [
            item
            for item in report.get(key, [])
            if levels.get(item.get("severity", "low"), 1) >= threshold
        ]

    return filtered


def format_report(report):
    lines = []
    lines.append("=== Suspicious Activity Report ===")

    lines.append("\n[1] Failed Login Bursts")
    if report["failed_login_bursts"]:
        for item in report["failed_login_bursts"]:
            lines.append(
                f"- IP {item['ip']} -> {item['count']} failed attempts in {item['window_min']} min "
                f"({item['from']} to {item['to']}) severity={item.get('severity', 'low')}"
            )
    else:
        lines.append("- None")

    lines.append("\n[2] IP Anomalies")
    if report["ip_anomalies"]:
        for item in report["ip_anomalies"]:
            lines.append(
                f"- IP {item['ip']} -> failed={item['failed']} success={item['success']} "
                f"reasons={', '.join(item['reasons'])} severity={item.get('severity', 'low')}"
            )
    else:
        lines.append("- None")

    lines.append("\n[3] Repeated Access Patterns")
    if report["repeated_access_patterns"]:
        for item in report["repeated_access_patterns"]:
            lines.append(
                f"- IP {item['ip']} repeatedly hit {item['resource']} "
                f"{item['count']} times in {item['window_min']} min severity={item.get('severity', 'low')}"
            )
    else:
        lines.append("- None")

    return "\n".join(lines)
