"""Campaign Detection: explainable threat relationship graph builder."""

from collections import defaultdict
from typing import Any, Dict, List


def build_threat_campaigns(db, user_id: str) -> List[Dict[str, Any]]:
    """Group related user-submitted URLs, domains, hashes, and incidents using explainable rules."""
    scans = list(db["scan_history"].find({"user_id": user_id}).sort("created_at", -1).limit(50))
    incidents = list(db["incident_reports"].find({"user_id": user_id}).sort("created_at", -1).limit(30))
    indicators = list(db["threat_indicators"].find({"user_id": user_id}).sort("created_at", -1).limit(50))

    # Group by shared hostname or shared high-risk keyword
    by_host: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    by_keyword: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    for s in scans:
        host = s.get("hostname", "")
        if host:
            by_host[host].append(s)
        for kw in s.get("features", {}).get("matched_keywords", [])[:3]:
            by_keyword[kw].append(s)

    campaigns: List[Dict[str, Any]] = []
    seen_ids = set()

    # 1. Hostname-linked clusters
    for host, items in by_host.items():
        if len(items) >= 1:
            cid = f"camp-host-{host}"
            if cid in seen_ids:
                continue
            seen_ids.add(cid)
            nodes = [{"id": f"host:{host}", "label": host, "type": "domain", "risk_level": items[0].get("risk_level", "Low")}]
            edges = []
            for idx, item in enumerate(items[:8]):
                node_id = f"scan:{str(item['_id'])}"
                nodes.append(
                    {
                        "id": node_id,
                        "label": item.get("normalized_url", "")[:48],
                        "type": "url",
                        "risk_level": item.get("risk_level", "Low"),
                    }
                )
                edges.append(
                    {
                        "source": node_id,
                        "target": f"host:{host}",
                        "link_reason": f"URL resolves to shared hostname '{host}'",
                    }
                )
            campaigns.append(
                {
                    "campaign_id": cid,
                    "title": f"Domain Cluster: {host}",
                    "link_rule": "Shared Hostname",
                    "severity": max((i.get("risk_level", "Low") for i in items), key=lambda r: {"Low": 1, "Medium": 2, "High": 3}.get(r, 0)),
                    "node_count": len(nodes),
                    "edge_count": len(edges),
                    "nodes": nodes,
                    "edges": edges,
                    "caveat": "Related indicators share technical attributes only; this does NOT prove a common attacker or organization.",
                }
            )

    # 2. Keyword-lure clusters (for >=2 scans sharing a phishing keyword)
    for kw, items in by_keyword.items():
        if len(items) >= 2:
            cid = f"camp-kw-{kw}"
            if cid in seen_ids:
                continue
            seen_ids.add(cid)
            nodes = [{"id": f"kw:{kw}", "label": f"Lure: {kw}", "type": "indicator", "risk_level": "Medium"}]
            edges = []
            for item in items[:8]:
                node_id = f"scan:{str(item['_id'])}"
                nodes.append(
                    {
                        "id": node_id,
                        "label": item.get("hostname", item.get("normalized_url", ""))[:40],
                        "type": "url",
                        "risk_level": item.get("risk_level", "Low"),
                    }
                )
                edges.append(
                    {
                        "source": node_id,
                        "target": f"kw:{kw}",
                        "link_reason": f"Both URLs contain suspicious lure keyword '{kw}'",
                    }
                )
            campaigns.append(
                {
                    "campaign_id": cid,
                    "title": f"Keyword Lure Cluster: '{kw}'",
                    "link_rule": "Shared Phishing Keyword",
                    "severity": "High" if any(i.get("risk_level") == "High" for i in items) else "Medium",
                    "node_count": len(nodes),
                    "edge_count": len(edges),
                    "nodes": nodes,
                    "edges": edges,
                    "caveat": "Shared keywords indicate similar lure themes, not attribution to a single threat actor.",
                }
            )

    # 3. APK / File hash indicators
    if indicators:
        cid = "camp-indicators-local"
        nodes = [{"id": "hub:indicators", "label": "Analyzed Artifacts", "type": "hub", "risk_level": "Medium"}]
        edges = []
        for ind in indicators[:10]:
            nid = f"ind:{str(ind['_id'])}"
            nodes.append(
                {
                    "id": nid,
                    "label": f"{ind.get('indicator_type', 'artifact')}: {ind.get('value', '')[:24]}",
                    "type": ind.get("indicator_type", "hash"),
                    "risk_level": ind.get("risk_level", "Low"),
                }
            )
            edges.append(
                {
                    "source": nid,
                    "target": "hub:indicators",
                    "link_reason": f"Submitted under analyst workspace ({ind.get('indicator_type', 'artifact')})",
                }
            )
        campaigns.append(
            {
                "campaign_id": cid,
                "title": "Submitted Artifact & Hash Indicators",
                "link_rule": "Analyst Investigation Artifacts",
                "severity": "Medium",
                "node_count": len(nodes),
                "edge_count": len(edges),
                "nodes": nodes,
                "edges": edges,
                "caveat": "Grouped by investigation context; does NOT imply common attacker attribution.",
            }
        )

    # 4. Incident category clusters
    if incidents:
        by_cat: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for inc in incidents:
            by_cat[inc.get("category", "other")].append(inc)
        for cat, items in by_cat.items():
            cid = f"camp-inc-{cat}"
            nodes = [{"id": f"cat:{cat}", "label": cat.replace("_", " ").title(), "type": "category", "risk_level": "Medium"}]
            edges = []
            for inc in items[:8]:
                nid = f"inc:{str(inc['_id'])}"
                nodes.append({"id": nid, "label": inc.get("title", "Incident")[:40], "type": "incident", "risk_level": "Medium"})
                edges.append({"source": nid, "target": f"cat:{cat}", "link_reason": f"Reported under category '{cat}'"})
            campaigns.append(
                {
                    "campaign_id": cid,
                    "title": f"Incident Cluster: {cat.replace('_', ' ').title()}",
                    "link_rule": "Shared Incident Category",
                    "severity": "Medium",
                    "node_count": len(nodes),
                    "edge_count": len(edges),
                    "nodes": nodes,
                    "edges": edges,
                    "caveat": "Category grouping reflects incident type similarity, not coordinated attribution.",
                }
            )

    return campaigns
