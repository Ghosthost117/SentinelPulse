import argparse
import json
import sys
from pathlib import Path
from .comparison import snapshot, compare
from .report import render


def main(argv=None):
    parser = argparse.ArgumentParser(description='Assess an offline Sentinel inventory')
    parser.add_argument('inventory', type=Path)
    parser.add_argument('--out', type=Path, default=Path('reports'))
    parser.add_argument('--baseline', type=Path, help='Earlier inventory with identical declared scope')
    args = parser.parse_args(argv)
    try:
        inventory = json.loads(args.inventory.read_text(encoding='utf-8'))
        report = snapshot(inventory)
        if args.baseline:
            report['comparison'] = compare(json.loads(args.baseline.read_text(encoding='utf-8')), inventory)
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out/'assessment.json').write_text(json.dumps(report, indent=2, ensure_ascii=False)+'\n', encoding='utf-8')
        (args.out/'assessment.html').write_text(render(report), encoding='utf-8')
    except (OSError, ValueError) as exc:
        print(f'Assessment failed: {exc}', file=sys.stderr)
        return 1
    print(f"{report['workspace']} | overall: {report['overall'] if report['overall'] is not None else 'N/A'}/100")
    for d in report['dimensions']:
        print(f"{d['name']}: {d['score']} ({d['passed']}/{d['total']})")
    print(f"{len(report['findings'])} findings. Reports: {args.out}")
    if 'comparison' in report:
        c = report['comparison']
        print(f"Baseline: {c['baseline_as_of']} | Score change: {c['overall_delta']} points")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
