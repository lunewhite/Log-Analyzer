import ipaddress
from collections import Counter, defaultdict
from datetime import timedelta


class SuspiciousDetector:
    def _is_private_ip(self, ip: str):
        try:
            return ipaddress.ip_address(ip).is_private
        except Exception:
            return False

    def detect(
        self,
        events,
        failed_threshold=5,
        failed_window_min=10,
        repeat_threshold=20,
        repeat_window_min=5,
    ):
        report = {
            "failed_login_bursts": [],
            "ip_anomalies": [],
            "repeated_access_patterns": [],
        }

        by_ip = defaultdict(list)
        for event in events:
            if event.ip:
                by_ip[event.ip].append(event)

        for ip, ip_events in by_ip.items():
            failed = sorted(
                [
                    event
                    for event in ip_events
                    if event.timestamp
                    and event.action in ("login", "web_login")
                    and event.status in ("failed", "401", "403")
                ],
                key=lambda item: item.timestamp,
            )
            left = 0
            best = 0
            span = None
            window = timedelta(minutes=failed_window_min)
            for right in range(len(failed)):
                while failed[right].timestamp - failed[left].timestamp > window:
                    left += 1
                count = right - left + 1
                if count > best:
                    best = count
                    span = (failed[left].timestamp, failed[right].timestamp)
            if best >= failed_threshold:
                severity = "high" if best >= (failed_threshold * 2) else "medium"
                report["failed_login_bursts"].append(
                    {
                        "ip": ip,
                        "count": best,
                        "window_min": failed_window_min,
                        "from": span[0].isoformat() if span else None,
                        "to": span[1].isoformat() if span else None,
                        "severity": severity,
                    }
                )

        ip_counts = Counter(event.ip for event in events if event.ip)
        for ip, ip_events in by_ip.items():
            users = {event.user for event in ip_events if event.user}
            failed_count = sum(
                1
                for event in ip_events
                if event.action in ("login", "web_login")
                and event.status in ("failed", "401", "403")
            )
            success_count = sum(
                1
                for event in ip_events
                if event.action in ("login", "web_login")
                and event.status in ("success", "200", "302")
            )

            reasons = []
            if len(users) >= 5:
                reasons.append(f"many_usernames_targeted={len(users)}")
            if failed_count >= 10 and success_count == 0:
                reasons.append("high_fail_no_success")
            if ip_counts[ip] <= 2 and failed_count > 0:
                reasons.append("rare_ip_with_failures")
            if self._is_private_ip(ip):
                reasons.append("private_source_ip")

            if reasons:
                if "high_fail_no_success" in reasons:
                    severity = "high"
                elif len(reasons) >= 2:
                    severity = "medium"
                else:
                    severity = "low"
                report["ip_anomalies"].append(
                    {
                        "ip": ip,
                        "failed": failed_count,
                        "success": success_count,
                        "reasons": reasons,
                        "severity": severity,
                    }
                )

        for ip, ip_events in by_ip.items():
            by_resource = defaultdict(list)
            for event in ip_events:
                if event.resource and event.timestamp:
                    by_resource[event.resource].append(event)

            for resource, resource_events in by_resource.items():
                resource_events.sort(key=lambda item: item.timestamp)
                left = 0
                best = 0
                span = None
                window = timedelta(minutes=repeat_window_min)
                for right in range(len(resource_events)):
                    while resource_events[right].timestamp - resource_events[left].timestamp > window:
                        left += 1
                    count = right - left + 1
                    if count > best:
                        best = count
                        span = (resource_events[left].timestamp, resource_events[right].timestamp)
                if best >= repeat_threshold:
                    severity = "high" if best >= (repeat_threshold * 2) else "medium"
                    report["repeated_access_patterns"].append(
                        {
                            "ip": ip,
                            "resource": resource,
                            "count": best,
                            "window_min": repeat_window_min,
                            "from": span[0].isoformat() if span else None,
                            "to": span[1].isoformat() if span else None,
                            "severity": severity,
                        }
                    )

        return report
