"""Compare like-for-like normalized inventories, not precomputed reports."""
import hashlib
import json
from .engine import assess, require

METHODOLOGY = '1.0'


def digest(value):
    payload = json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(payload.encode('utf-8')).hexdigest()


def scope_digest(data):
    return digest({key: sorted(data['scope'][key]) for key in ('telemetry', 'techniques', 'identity_scenarios', 'automation_scenarios')})


def snapshot(data):
    report = assess(data)
    report['provenance'] = {'methodology_version': METHODOLOGY, 'schema_version': data['schema_version'],
                            'inventory_sha256': digest(data), 'scope_sha256': scope_digest(data)}
    return report


def compare(baseline, current):
    old, new = snapshot(baseline), snapshot(current)
    require(old['workspace'] == new['workspace'], 'comparison requires the same workspace name')
    require(old['source_type'] == new['source_type'], 'comparison requires the same source type')
    require(old['as_of'] < new['as_of'], 'baseline date must precede current date')
    require(old['provenance']['scope_sha256'] == new['provenance']['scope_sha256'], 'scope changed; rebaseline before comparing scores')
    def delta(a, b):
        return None if a is None or b is None else round(b-a, 1)
    changes = []
    dimensions = []
    for a, b in zip(old['dimensions'], new['dimensions']):
        before = {c['name']: c for c in a['checks']}
        after = {c['name']: c for c in b['checks']}
        for key in sorted(before.keys() | after.keys()):
            x, y = before.get(key), after.get(key)
            if x is None: status = 'added'
            elif y is None: status = 'removed'
            elif x['passed'] != y['passed']: status = 'improved' if y['passed'] else 'regressed'
            else: continue
            changes.append({'dimension': b['name'], 'check': key, 'status': status,
                            'before': x, 'after': y})
        dimensions.append({'name': b['name'], 'before': a['score'], 'after': b['score'],
                           'delta': delta(a['score'], b['score']), 'before_total': a['total'], 'after_total': b['total']})
    return {'baseline_as_of': old['as_of'], 'current_as_of': new['as_of'],
            'baseline_sha256': old['provenance']['inventory_sha256'],
            'overall_before': old['overall'], 'overall_after': new['overall'],
            'overall_delta': delta(old['overall'], new['overall']), 'dimensions': dimensions,
            'check_changes': changes,
            'notes': ['Same declared scope and scoring methodology; inventory and evidence can change.',
                      'Workspace name is a label, not authenticated identity. Verify snapshot origin.',
                      'Added or removed checks are not resolved gaps; review denominator changes.',
                      'Score changes are not measured changes in breach probability.']}
