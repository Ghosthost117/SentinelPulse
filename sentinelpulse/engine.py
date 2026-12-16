"""Deterministic, offline assessment of a normalized Sentinel inventory."""
from datetime import date
from collections import Counter
import re

class ValidationError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise ValidationError(message)


def date_value(value, label):
    require(isinstance(value, str) and re.fullmatch(r'\d{4}-\d{2}-\d{2}', value), f'{label}: expected YYYY-MM-DD')
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise ValidationError(f'{label}: invalid date') from exc


def strings(value, label):
    require(isinstance(value, list) and all(isinstance(x, str) and x.strip() for x in value), f'{label}: expected list of nonempty strings')
    require(len(value) == len(set(value)), f'{label}: duplicate entries')
    return value


def records(data, name):
    items = data.get(name)
    require(isinstance(items, list) and all(isinstance(x, dict) for x in items), f'{name}: expected list of objects')
    return items


def unique(items, key, name):
    keys = strings([x.get(key) for x in items], name)
    return dict(zip(keys, items))


def boolean(row, key):
    require(type(row.get(key)) is bool, f'{key}: expected boolean')


def nonnegative(row, key):
    require(type(row.get(key)) is int and row[key] >= 0, f'{key}: expected nonnegative integer')


def validate(data):
    require(isinstance(data, dict), 'inventory must be an object')
    require(type(data.get('schema_version')) is int and data['schema_version'] == 1, 'unsupported schema_version')
    require(data.get('source_type') in ('synthetic', 'offline_export'), 'source_type must be synthetic or offline_export')
    require(isinstance(data.get('workspace'), str) and data['workspace'].strip(), 'workspace required')
    as_of = date_value(data.get('as_of'), 'as_of')
    scope = data.get('scope')
    require(isinstance(scope, dict), 'scope required')
    for key in ('telemetry', 'techniques', 'identity_scenarios', 'automation_scenarios'):
        require(strings(scope.get(key), f'scope.{key}'), f'scope.{key} cannot be empty')
    require(all(re.fullmatch(r'T\d{4}(?:\.\d{3})?', t) for t in scope['techniques']), 'invalid technique ID format')
    sources = records(data, 'sources'); unique(sources, 'name', 'sources.name')
    for row in sources:
        boolean(row, 'enabled')
        if row.get('last_event') is not None:
            require(date_value(row['last_event'], 'last_event') <= as_of, 'last_event in future')
    rules = records(data, 'rules'); unique(rules, 'id', 'rules.id')
    for row in rules:
        require(isinstance(row.get('name'), str) and row['name'].strip(), 'rule name required')
        require(row.get('severity') in ('low', 'medium', 'high', 'critical'), 'invalid severity')
        for key in ('enabled', 'tested', 'runbook'):
            boolean(row, key)
        require(isinstance(row.get('owner'), str), 'owner must be a string')
        if row.get('last_review') is not None:
            require(date_value(row['last_review'], 'last_review') <= as_of, 'last_review in future')
        for key in ('techniques', 'identity_scenarios', 'required_sources'):
            strings(row.get(key), key)
        require(all(re.fullmatch(r'T\d{4}(?:\.\d{3})?', t) for t in row['techniques']), 'invalid rule technique ID format')
        require(row['required_sources'], 'rule must declare required_sources')
        for key in ('alerts_90d', 'reviewed_alerts', 'benign_alerts'):
            nonnegative(row, key)
        require(row['benign_alerts'] <= row['reviewed_alerts'] <= row['alerts_90d'], 'alert counts inconsistent')
    automations = records(data, 'automations'); unique(automations, 'scenario', 'automations.scenario')
    for row in automations:
        for key in ('enabled', 'tested', 'disruptive', 'approval_gate'):
            boolean(row, key)
    return as_of


def assess(data):
    as_of = validate(data)
    scope = data['scope']; rules = data['rules']; active = [r for r in rules if r['enabled']]
    sources = {r['name']: r for r in data['sources']}
    automations = {r['scenario']: r for r in data['automations']}
    findings = []
    dimensions = []

    def finding(priority, area, subject, evidence, action, horizon):
        findings.append(dict(priority=priority, area=area, subject=subject, evidence=evidence, action=action, horizon=horizon))

    def dimension(name, checks):
        passed = sum(c['passed'] for c in checks)
        dimensions.append(dict(name=name, passed=passed, total=len(checks), score=round(100*passed/len(checks), 1) if checks else None, checks=checks))

    def check(name, passed, evidence):
        return dict(name=name, passed=bool(passed), evidence=evidence)

    def source_healthy(name):
        row = sources.get(name)
        return bool(row and row['enabled'] and row.get('last_event') and (as_of-date_value(row['last_event'], 'last_event')).days <= 1)

    checks = []
    for name in scope['telemetry']:
        row = sources.get(name)
        ok = source_healthy(name)
        evidence = 'not in inventory' if not row else f"enabled={row['enabled']}; last event={row.get('last_event') or 'unknown'}"
        checks.append(check(name, ok, evidence))
        if not ok:
            finding('high', 'Telemetry', name, evidence, 'Verify connector configuration and ingestion; restore or document expected inactivity.', '0–30 days')
    dimension('Telemetry coverage', checks)

    checks = []
    for r in active:
        recent = bool(r.get('last_review') and (as_of-date_value(r['last_review'], 'last_review')).days <= 90)
        for control, ok, evidence in [('owner', bool(r['owner'].strip()), r['owner'] or 'missing'), ('review <=90d', recent, r.get('last_review') or 'missing'), ('test evidence', r['tested'], str(r['tested'])), ('healthy sources', all(source_healthy(s) for s in r['required_sources']), ', '.join(s for s in r['required_sources'] if not source_healthy(s)) or 'all healthy')]:
            checks.append(check(f"{r['id']}: {control}", ok, evidence))
            if not ok:
                finding('high' if control=='healthy sources' else 'medium', 'Rule quality', r['id'], f'{control}: {evidence}', 'Restore rule prerequisites.' if control=='healthy sources' else 'Assign owner, review logic and record test evidence as applicable.', '0–30 days' if control=='healthy sources' else '31–60 days')
        if r['alerts_90d'] == 0:
            finding('low', 'Alert review', r['id'], 'Zero alerts in 90-day snapshot; not proof of a broken rule.', 'Check event volume, query execution and threat prevalence before tuning.', '61–90 days')
        if r['reviewed_alerts'] >= 20 and r['benign_alerts']/r['reviewed_alerts'] >= .60:
            finding('medium', 'Alert review', r['id'], f"{r['benign_alerts']}/{r['reviewed_alerts']} reviewed alerts classified benign", 'Review classification sample and tune with regression tests; do not disable automatically.', '31–60 days')
    dimension('Detection rule quality', checks)
    eligible = [r for r in active if r['tested'] and all(source_healthy(s) for s in r['required_sources'])]
    for name, key, label in [('MITRE coverage', 'techniques', 'ATT&CK'), ('Identity monitoring', 'identity_scenarios', 'Identity')]:
        checks = []
        for target in scope[key]:
            matches = [r['id'] for r in eligible if target in r[key]]
            checks.append(check(target, bool(matches), ', '.join(matches) or 'no enabled, tested rule with healthy dependencies'))
            if not matches:
                finding('medium' if key=='techniques' else 'high', label, target, 'No eligible mapped rule in snapshot.', 'Validate telemetry and develop or test a detection for this scoped target.', '31–60 days' if key=='techniques' else '0–30 days')
        dimension(name, checks)
    checks = []
    for scenario in scope['automation_scenarios']:
        row = automations.get(scenario)
        ok = bool(row and row['enabled'] and row['tested'] and (not row['disruptive'] or row['approval_gate']))
        evidence = 'not inventoried' if not row else f"enabled={row['enabled']}; tested={row['tested']}; disruptive={row['disruptive']}; approval={row['approval_gate']}"
        checks.append(check(scenario, ok, evidence))
        if not ok:
            unsafe = bool(row and row['enabled'] and row['disruptive'] and not row['approval_gate'])
            finding('high' if unsafe else 'medium', 'Automation', scenario, evidence, 'Add approval control and test before enabling disruptive actions.' if unsafe else 'Implement and exercise a documented playbook.', '0–30 days' if unsafe else '31–60 days')
    dimension('Automation maturity', checks)
    checks = []
    for r in active:
        if r['severity'] in ('high', 'critical'):
            ok = bool(r['owner'].strip() and r['runbook'])
            checks.append(check(r['id'], ok, f"owner={r['owner'] or 'missing'}; runbook={r['runbook']}"))
            if not ok:
                finding('high', 'IR integration', r['id'], 'High/critical rule missing owner or runbook.', 'Assign an incident owner and document escalation and response steps.', '0–30 days')
    dimension('IR integration', checks)
    order = ['Telemetry coverage','Detection rule quality','MITRE coverage','Automation maturity','Identity monitoring','IR integration']
    dimensions.sort(key=lambda d: order.index(d['name']))
    # Do not silently average away missing dimensions.
    overall = round(sum(d['score'] for d in dimensions)/len(dimensions),1) if all(d['score'] is not None for d in dimensions) else None
    findings.sort(key=lambda f: ({'high':0,'medium':1,'low':2}[f['priority']], f['area'], f['subject']))
    return dict(workspace=data['workspace'], as_of=data['as_of'], source_type=data['source_type'], overall=overall, dimensions=dimensions, findings=findings, priority_counts=dict(Counter(f['priority'] for f in findings)), inventory=dict(rules=len(rules), active_rules=len(active), sources=len(sources), automations=len(automations)))
