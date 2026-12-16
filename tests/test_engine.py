import copy
import json
from pathlib import Path
import unittest
from sentinelpulse.engine import assess, ValidationError
from sentinelpulse.report import render
from sentinelpulse.__main__ import main
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]

class AssessmentTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((ROOT/'fixtures/demo.json').read_text())
    def scores(self):
        return {d['name']:d['score'] for d in assess(self.data)['dimensions']}
    def test_demo(self):
        result = assess(self.data)
        self.assertEqual(result['overall'],65.3)
        self.assertEqual(len(result['findings']),14)
        self.assertEqual(self.scores(), {'Telemetry coverage':60.0,'Detection rule quality':80.0,'MITRE coverage':60.0,'Automation maturity':50.0,'Identity monitoring':75.0,'IR integration':66.7})
    def test_input_unchanged(self):
        before=copy.deepcopy(self.data); assess(self.data); self.assertEqual(before,self.data)
    def test_missing_source(self):
        self.assertEqual(self.scores()['Telemetry coverage'],60)
    def test_source_recovery(self):
        self.data['sources'][3]['last_event']='2026-12-15'
        self.assertEqual(self.scores()['Telemetry coverage'],80)
        self.assertEqual(self.scores()['Detection rule quality'],85)
    def test_source_boundary(self):
        self.data['sources'][2]['last_event']='2026-12-13'
        self.assertEqual(self.scores()['Telemetry coverage'],40)
    def test_disabled_rule_excluded(self):
        self.assertEqual(self.scores()['MITRE coverage'],60)
        self.data['rules'][0]['enabled']=False
        self.assertEqual(self.scores()['Identity monitoring'],50)
    def test_untested_rule_not_coverage(self):
        self.data['rules'][2]['tested']=False
        self.assertEqual(self.scores()['MITRE coverage'],40)
    def test_stale_source_not_coverage(self):
        self.data['rules'][3]['tested']=True
        self.assertEqual(self.scores()['MITRE coverage'],60)
    def test_disruptive_needs_approval(self):
        self.data['automations'][2]['tested']=True
        self.assertEqual(self.scores()['Automation maturity'],50)
        self.data['automations'][2]['approval_gate']=True
        self.assertEqual(self.scores()['Automation maturity'],75)
    def test_zero_alerts_not_failure(self):
        before=self.scores()
        self.data['rules'][0].update(alerts_90d=0, reviewed_alerts=0, benign_alerts=0)
        self.assertEqual(self.scores(),before)
        self.assertTrue(any(f['subject']=='SP-001' and f['area']=='Alert review' for f in assess(self.data)['findings']))
    def test_benign_sample_minimum(self):
        self.data['rules'][1].update(reviewed_alerts=19, benign_alerts=19)
        self.assertFalse(any(f['subject']=='SP-002' and f['area']=='Alert review' for f in assess(self.data)['findings']))
    def test_no_rules_no_overall(self):
        self.data['rules']=[]
        self.assertIsNone(assess(self.data)['overall'])
        self.assertIsNone(self.scores()['IR integration'])
    def test_empty_scope_rejected(self):
        self.data['scope']['telemetry']=[]
        with self.assertRaises(ValidationError): assess(self.data)
    def test_duplicate_id_rejected(self):
        self.data['rules'].append(self.data['rules'][0])
        with self.assertRaises(ValidationError): assess(self.data)
    def test_future_date_rejected(self):
        self.data['sources'][0]['last_event']='2027-01-01'
        with self.assertRaises(ValidationError): assess(self.data)
    def test_invalid_date_rejected(self):
        self.data['sources'][0]['last_event']='2026-02-30'
        with self.assertRaises(ValidationError): assess(self.data)
    def test_wrong_bool_rejected(self):
        self.data['rules'][0]['tested']='false'
        with self.assertRaises(ValidationError): assess(self.data)
    def test_bad_counts_rejected(self):
        self.data['rules'][0]['benign_alerts']=1000
        with self.assertRaises(ValidationError): assess(self.data)
    def test_unknown_schema_rejected(self):
        self.data['schema_version']=2
        with self.assertRaises(ValidationError): assess(self.data)
    def test_escaped_html(self):
        self.data['workspace']='<script>alert(1)</script>'
        html=render(assess(self.data))
        self.assertNotIn('<script>',html)
        self.assertIn('&lt;script&gt;',html)
    def test_cli_outputs(self):
        with TemporaryDirectory() as tmp:
            self.assertEqual(main([str(ROOT/'fixtures/demo.json'),'--out',tmp]),0)
            self.assertEqual(json.loads((Path(tmp)/'assessment.json').read_text())['overall'],65.3)
            self.assertIn('Prioritized remediation roadmap',(Path(tmp)/'assessment.html').read_text())
    def test_cli_bad_input(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/'bad.json'; p.write_text('{}')
            self.assertEqual(main([str(p),'--out',str(Path(tmp)/'out')]),1)
            self.assertFalse((Path(tmp)/'out').exists())
    def test_priority_order(self):
        priorities=[{'high':0,'medium':1,'low':2}[f['priority']] for f in assess(self.data)['findings']]
        self.assertEqual(priorities,sorted(priorities))
