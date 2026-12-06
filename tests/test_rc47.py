import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from operations.ci_report_contract import CONNECTORS, reports, validate_archive, audit, gates


class ReportContractTests(unittest.TestCase):
    def archive(self, root, entries):
        path=root/'evidence.zip'
        with zipfile.ZipFile(path,'w') as stream:
            for name,row in entries:
                stream.writestr(name,json.dumps(row))
        return path

    def test_every_connector_contract_and_false_claims(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for label,(name,expected) in CONNECTORS.items():
                row={'status':'passed','production_approved':False,**expected}
                validate_archive(label,self.archive(root,[(name,row)]),'v','m')
                for key in expected:
                    altered=dict(row)
                    del altered[key]
                    with self.subTest(label=label,missing=key),self.assertRaises(ValueError):
                        validate_archive(label,self.archive(root,[(name,altered)]),'v','m')
                row['production_approved']=True
                with self.assertRaises(ValueError):
                    validate_archive(label,self.archive(root,[(name,row)]),'v','m')

    def test_integer_cannot_replace_boolean(self):
        label='kafka-replication-evidence'
        name,expected=CONNECTORS[label]
        row={'status':'passed','production_approved':False,**expected,'leader_loss_recovered':1}
        with tempfile.TemporaryDirectory() as tmp,self.assertRaises(ValueError):
            validate_archive(label,self.archive(Path(tmp),[(name,row)]),'v','m')

    def test_archive_names_exact(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for entries in ([('other.json',{})],[('report.json',{}),('../report.json',{})],
                            [('report.json',{}),('report.json',{})]):
                with self.assertRaises(ValueError):
                    reports(self.archive(root,entries),('report.json',))

    def test_audit_requires_inventory_and_no_findings(self):
        row={'dependencies':[{'name':'demo','version':'1','vulns':[]}],'fixes':[]}
        audit(row)
        for invalid in (dict(row,dependencies=[]),dict(row,dependencies=[{'name':'demo','skip_reason':'unknown'}]),
                        dict(row,dependencies=[{'name':'demo','version':'1','vulns':[{'id':'example'}]}])):
            with self.assertRaises(ValueError):audit(invalid)

    def test_gate_report_rejects_missing_and_duplicate(self):
        row={'production_approved':False,'gates':[{'gate':'test','status':'passed','returncode':0}]}
        gates(row,{'test':'passed'})
        for entries in ([],row['gates']*2,[dict(row['gates'][0],returncode=False)]):
            with self.assertRaises(ValueError):gates(dict(row,gates=entries),{'test':'passed'})
