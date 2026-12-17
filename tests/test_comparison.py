import copy
import json
from pathlib import Path
import unittest
from tempfile import TemporaryDirectory
from sentinelpulse.comparison import snapshot, compare
from sentinelpulse.engine import ValidationError
from sentinelpulse.report import render
from sentinelpulse.__main__ import main

ROOT = Path(__file__).resolve().parents[1]

class ComparisonTests(unittest.TestCase):
    def setUp(self):
        self.old = json.loads((ROOT/'fixtures/demo.json').read_text())
        self.new = json.loads((ROOT/'fixtures/followup.json').read_text())

    def test_delta(self):
        c = compare(self.old, self.new)
        self.assertEqual((c['overall_before'],c['overall_after'],c['overall_delta']),(65.3,86.1,20.8))

    def test_regression_despite_improvement(self):
        c = compare(self.old, self.new)
        self.assertTrue(any(x['status']=='regressed' and x['check']=='legacy_auth' for x in c['check_changes']))

    def test_new_checks_not_improvements(self):
        c = compare(self.old, self.new)
        self.assertEqual(sum(x['status']=='added' for x in c['check_changes']),4)

    def test_removed_checks_not_improvements(self):
        self.new['rules'][0]['enabled']=False
        c = compare(self.old, self.new)
        self.assertTrue(any(x['status']=='removed' and x['check'].startswith('SP-001') for x in c['check_changes']))

    def test_scope_change_rejected(self):
        self.new['scope']['telemetry'].pop()
        with self.assertRaisesRegex(ValidationError,'scope changed'): compare(self.old,self.new)

    def test_scope_order_ignored(self):
        self.new['scope']['telemetry'].reverse()
        self.assertEqual(compare(self.old,self.new)['overall_delta'],20.8)

    def test_workspace_change_rejected(self):
        self.new['workspace']='Another workspace'
        with self.assertRaisesRegex(ValidationError,'workspace'): compare(self.old,self.new)

    def test_source_change_rejected(self):
        self.new['source_type']='offline_export'
        with self.assertRaisesRegex(ValidationError,'source type'): compare(self.old,self.new)

    def test_date_order_rejected(self):
        with self.assertRaisesRegex(ValidationError,'date'): compare(self.new,self.old)

    def test_missing_dimension_delta(self):
        self.new['rules']=[]
        self.assertIsNone(compare(self.old,self.new)['overall_delta'])

    def test_hash_changes_with_evidence(self):
        x=snapshot(self.old)['provenance']; self.old['rules'][0]['owner']='Different owner'; y=snapshot(self.old)['provenance']
        self.assertNotEqual(x['inventory_sha256'],y['inventory_sha256'])
        self.assertEqual(x['scope_sha256'],y['scope_sha256'])

    def test_hash_canonical_key_order(self):
        reordered=dict(reversed(list(self.old.items())))
        self.assertEqual(snapshot(self.old)['provenance'],snapshot(reordered)['provenance'])

    def test_compare_does_not_mutate(self):
        before=copy.deepcopy((self.old,self.new)); compare(self.old,self.new); self.assertEqual(before,(self.old,self.new))

    def test_cli_and_html(self):
        with TemporaryDirectory() as tmp:
            self.assertEqual(main([str(ROOT/'fixtures/followup.json'),'--baseline',str(ROOT/'fixtures/demo.json'),'--out',tmp]),0)
            report=json.loads((Path(tmp)/'assessment.json').read_text())
            self.assertEqual(report['comparison']['overall_delta'],20.8)
            html=(Path(tmp)/'assessment.html').read_text()
            self.assertIn('Snapshot comparison',html); self.assertIn('regressed',html); self.assertIn('Assessment provenance',html)

    def test_comparison_html_escaping(self):
        self.new['rules'][1]['owner']='<img src=x onerror=alert(1)>'
        self.old['rules'][1]['owner']=''
        report=snapshot(self.new);report['comparison']=compare(self.old,self.new)
        html=render(report)
        self.assertNotIn('<img src=x',html);self.assertIn('&lt;img src=x',html)
