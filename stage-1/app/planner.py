"""Stage 1 patch planner obeying spec §1 rules 3 and 4 and minimizing quarter loss."""
from __future__ import annotations

import math
from typing import Any

from app.validation import version_in_ranges

BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


def compute_fix_by(opened_day: int, severity: int) -> int:
    """Compute fix_by day from opened_day and severity (spec §9)."""
    for floor, days in BANDS:
        if severity >= floor:
            return opened_day + days
    return opened_day + 180


def exposure_weight(criticality: int, severity: int, exploited_day: int | None,
                    day: int, fix_by: int) -> int:
    """Exact weight of an open exposure on `day` (spec §11)."""
    exp_mult = 10 if (exploited_day is not None and exploited_day <= day) else 1
    due_mult = 5 if day > fix_by else 1
    return criticality * severity * exp_mult * due_mult


def _window_risk(
    crit: int,
    severity: int,
    exploited_day: int | None,
    likelihood: int,
    published_day: int,
    due: int,
    day: int,
    next_win: int,
) -> float:
    """Expected exposure weight summed over [day, day + next_win - 1]."""
    if severity == 0:
        return 0.0
    base = crit * severity
    if exploited_day is not None and exploited_day <= day:
        total = 0.0
        for k in range(next_win):
            total += base * 10.0 * (5.0 if (day + k) > due else 1.0)
        return total
    if likelihood <= 0:
        total = 0.0
        for k in range(next_win):
            total += base * (5.0 if (day + k) > due else 1.0)
        return total
    age = max(0, day - published_day)
    age_factor = (likelihood / 1000.0) * math.exp(-age / 25.0)
    total = 0.0
    for k in range(next_win):
        t = day + k
        rem_prob = age_factor * (1.0 - math.exp(-(k + 1) / 12.0))
        em = 1.0 + 9.0 * min(1.0, max(0.0, rem_prob))
        dm = 5.0 if t > due else 1.0
        total += base * em * dm
    return total


def choose_plan(
    day: int,
    slots: int,
    deployments: dict[str, Any],
    exposures_by_dep: dict[str, dict[str, Any]],
    advisories: dict[str, Any],
    advisories_by_pkg: dict[str, list[Any]],
    releases: dict[str, dict[str, Any]],
) -> list[dict[str, str]]:
    """Select up to `slots` upgrades for `day` obeying spec §1 rules 3 and 4."""
    if slots <= 0:
        return []

    day_mod = day % 7
    candidates: list[tuple[float, int, int, str, str, str]] = []

    # Cache per-package sorted releases [(ver_tuple, ver_str)] descending for this call.
    sorted_releases_cache: dict[str, list[tuple[tuple[int, int, int], str]]] = {}

    for dep_id, dep in deployments.items():
        if day_mod not in dep.windows_set:
            continue
        dep_exps = exposures_by_dep.get(dep_id)
        if not dep_exps:
            continue

        next_win = 7
        for k in range(1, 8):
            if (day + k) % 7 in dep.windows_set:
                next_win = k
                break

        open_by_pkg: dict[str, list[Any]] = {}
        for exp in dep_exps.values():
            open_by_pkg.setdefault(exp.package, []).append(exp)

        crit = dep.criticality

        for pkg, open_list in open_by_pkg.items():
            pkg_releases = releases.get(pkg)
            if not pkg_releases:
                continue
            cur_info = dep.packages.get(pkg)
            if cur_info is None:
                continue
            _, cur_t = cur_info

            desc_rels = sorted_releases_cache.get(pkg)
            if desc_rels is None:
                desc_rels = sorted(
                    ((rel.version_tuple, rel.version) for rel in pkg_releases.values()),
                    reverse=True,
                )
                sorted_releases_cache[pkg] = desc_rels

            newer_versions: list[tuple[tuple[int, int, int], str]] = []
            for vt, vs in desc_rels:
                if vt > cur_t:
                    newer_versions.append((vt, vs))
                else:
                    break
            if not newer_versions:
                continue

            pkg_advs = advisories_by_pkg.get(pkg, ())
            open_adv_ids = {exp.advisory_id for exp in open_list}

            best_target: tuple[float, int, tuple[int, int, int], str, list[Any], list[Any]] | None = None
            for ver_t, ver_str in newer_versions:
                closed_exps = [
                    exp for exp in open_list
                    if not version_in_ranges(ver_t, advisories[exp.advisory_id].ranges)
                ]
                if not closed_exps:
                    continue

                residual_penalty = 0.0
                newly_opened: list[Any] = []
                for adv in pkg_advs:
                    if version_in_ranges(ver_t, adv.ranges):
                        if adv.advisory_id in open_adv_ids:
                            due = dep_exps[adv.advisory_id].fix_by
                        else:
                            due = compute_fix_by(day, adv.severity)
                            newly_opened.append(adv)
                        residual_penalty += _window_risk(
                            crit, adv.severity, adv.exploited_day, adv.likelihood,
                            adv.published_day, due, day, next_win,
                        )

                key = (-residual_penalty, len(closed_exps), ver_t)
                if best_target is None or key > (best_target[0], best_target[1], best_target[2]):
                    best_target = (key[0], key[1], ver_t, ver_str, closed_exps, newly_opened)
                # Fast path: newest release closes every open exposure on this pkg with zero residual risk.
                if residual_penalty == 0.0 and len(closed_exps) == len(open_list):
                    break

            if best_target is None:
                continue

            _, closed_count, _, target_ver, closed_exps, newly_opened = best_target

            saved_score = 0.0
            today_saved = 0
            for exp in closed_exps:
                adv = advisories[exp.advisory_id]
                today_saved += exposure_weight(crit, adv.severity, adv.exploited_day, day, exp.fix_by)
                saved_score += _window_risk(
                    crit, adv.severity, adv.exploited_day, adv.likelihood,
                    adv.published_day, exp.fix_by, day, next_win,
                )

            for adv in newly_opened:
                due = compute_fix_by(day, adv.severity)
                today_saved -= exposure_weight(crit, adv.severity, adv.exploited_day, day, due)
                saved_score -= _window_risk(
                    crit, adv.severity, adv.exploited_day, adv.likelihood,
                    adv.published_day, due, day, next_win,
                )

            candidates.append((saved_score, today_saved, closed_count, dep_id, pkg, target_ver))

    candidates.sort(key=lambda item: (-item[0], -item[1], -item[2], item[3], item[4]))

    chosen = candidates[:slots]
    return [
        {"deployment_id": dep_id, "package": pkg, "version": ver}
        for _, _, _, dep_id, pkg, ver in chosen
    ]
