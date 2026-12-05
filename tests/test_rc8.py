import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from urllib.error import HTTPError
from operations.native_install import bundle, nginx_config, prepare_unit, environment_errors, verify_wheelhouse, tls_path
from operations.monitoring import METRICS, render_metrics, readiness_url, probe, NoRedirect
from operations.setup_config import configuration
from cryptography.fernet import Fernet


class NativeDeploymentTests(unittest.TestCase):
    def test_bundle_generation(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/'bundle'
            names=bundle(out,'portal.example.org','/etc/ssl/cert.pem','/etc/ssl/key.pem')
            self.assertEqual(len(names),7)
            config=(out/'datamanone.conf').read_text()
            self.assertIn('server_name portal.example.org;',config)
            self.assertIn('ssl_certificate /etc/ssl/cert.pem;',config)
            self.assertIn('proxy_set_header X-DMO-Identity "";',config)
            self.assertIn('proxy_set_header X-DMO-MTLS "";',config)
            self.assertIn('127.0.0.1:8010', (out/'datamanone.service').read_text())
            self.assertNotIn('--purge', [line for line in (out/'datamanone-maintenance.service').read_text().splitlines() if line.startswith('ExecStart=')][0])
            with self.assertRaises(FileExistsError):bundle(out,'portal.example.org','/cert','/key')

    def test_host_and_path_injection_rejected(self):
        for value in ('bad;host','host\nserver','*','-example.org'):
            with self.subTest(value=value),self.assertRaises(ValueError):nginx_config(value,'/cert','/key')
        for value in ('/cert;include /etc/passwd','/cert\nfoo','../cert','/etc/../cert','/cert$var','//cert','/cert/','/./cert'):
            with self.subTest(value=value),self.assertRaises(ValueError):tls_path(value)

    def test_invalid_bundle_creates_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/'bundle'
            with self.assertRaises(ValueError):bundle(out,'portal.example.org','/cert','/cert')
            self.assertFalse(out.exists())

    def test_schema_preparation_explicit(self):
        unit=prepare_unit('portal.example.org')
        self.assertIn('User=datamanone',unit)
        self.assertIn('check-env --host portal.example.org',unit)
        self.assertLess(unit.index('makemigrations --check'),unit.index('migrate --noinput'))
        self.assertIn('ReadWritePaths=/opt/datamanone/staticfiles',unit)
        self.assertNotIn('[Install]',unit)

    def test_proxy_configuration_opt_in(self):
        args=('portal.example.org','db.example.org',5432,'dmo','dmo','password','/ca.pem')
        default=configuration(*args)
        self.assertNotIn('DMO_TRUST_PROXY',default)
        native=configuration(*args,native_proxy=True)
        self.assertIn('DMO_TRUST_PROXY="1"',native)
        self.assertRegex(native,r'DMO_METRICS_TOKEN="[A-Za-z0-9_-]{64}"')

    def test_environment_rejects_wrong_hostname_proxy_and_mtls(self):
        with tempfile.TemporaryDirectory() as d:
            ca=Path(d)/'ca.pem';ca.write_text('test')
            env={'DMO_DEBUG':'0','DMO_SECRET_KEY':'s'*60,'DMO_ALLOWED_HOSTS':'portal.example.org','DMO_CSRF_ORIGINS':'https://portal.example.org','DMO_DB_HOST':'db.example.org','DMO_DB_PASSWORD':'secret','DMO_DB_SSLROOTCERT':str(ca),'DMO_TRUST_PROXY':'1','DMO_METRICS_TOKEN':'t'*64,'DMO_LOCAL_MFA':'1','DMO_MFA_KEY':Fernet.generate_key().decode()}
            self.assertEqual(environment_errors(env,'portal.example.org'),[])
            for field,value in [('DMO_ALLOWED_HOSTS','another.example.org'),('DMO_CSRF_ORIGINS','http://portal.example.org'),('DMO_TRUST_PROXY','0'),('DMO_REQUIRE_AGENT_MTLS','1'),('DMO_SSO_ENABLED','1'),('DMO_METRICS_TOKEN','short'),('DMO_METRICS_TOKEN',''),('DMO_LOCAL_MFA','0'),('DMO_OIDC_ENABLED','1'),('DMO_DEBUG','1')]:
                with self.subTest(field=field):self.assertTrue(environment_errors({**env,field:value},'portal.example.org'))

    def wheelhouse(self,path):
        path=Path(path);wheel=path/'sample-1.0-py3-none-any.whl';wheel.write_bytes(b'wheel fixture')
        (path/'SHA256SUMS').write_text(hashlib.sha256(wheel.read_bytes()).hexdigest()+'  ./'+wheel.name+'\n')
        return path,wheel

    def test_wheelhouse_complete(self):
        with tempfile.TemporaryDirectory() as d:
            path,wheel=self.wheelhouse(d)
            self.assertEqual(verify_wheelhouse(path),1)
            wheel.write_bytes(b'changed')
            with self.assertRaises(ValueError):verify_wheelhouse(path)

    def test_wheelhouse_unlisted(self):
        with tempfile.TemporaryDirectory() as d:
            path,wheel=self.wheelhouse(d);(path/'extra.whl').touch()
            with self.assertRaises(ValueError):verify_wheelhouse(path)

    def test_wheelhouse_duplicate_and_traversal(self):
        with tempfile.TemporaryDirectory() as d:
            path,wheel=self.wheelhouse(d);manifest=path/'SHA256SUMS';line=manifest.read_text();manifest.write_text(line*2)
            with self.assertRaises(ValueError):verify_wheelhouse(path)
            manifest.write_text('0'*64+'  ../evil.whl\n')
            with self.assertRaises(ValueError):verify_wheelhouse(path)

    def test_wheelhouse_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            path,wheel=self.wheelhouse(d)
            wheel.unlink()
            try:wheel.symlink_to(path/'SHA256SUMS')
            except (OSError,NotImplementedError):self.skipTest('Symlinks unsupported')
            with self.assertRaises(ValueError):verify_wheelhouse(path)


class MonitoringTests(unittest.TestCase):
    def test_metric_contract(self):
        values={key:i for i,key in enumerate(METRICS)};text=render_metrics(values)
        self.assertEqual(text.count('# TYPE '),13)
        self.assertNotIn('{',text)
        self.assertIn('dmo_reports_stalled 9\n',text)
        for value in (-1,True,'0\nmalicious_metric 1'):
            with self.assertRaises(ValueError):render_metrics({**values,METRICS[0]:value})
        with self.assertRaises(ValueError):render_metrics({**values,'unknown':1})

    def test_probe_rejects_unsafe_urls(self):
        for value in ('http://portal.example.org/health/ready/','https://user:pass@portal.example.org/health/ready/','https://portal.example.org/health/ready/?x=1','https://portal.example.org/health/ready/#abc','https://portal.example.org/health/metrics/','https://portal.example.org:99999/health/ready/'):
            with self.subTest(value=value),self.assertRaises(ValueError):readiness_url(value)

    def response(self,body,status=200):
        opener=Mock();response=Mock();response.status=status;response.read.return_value=body
        opener.open.return_value.__enter__=Mock(return_value=response);opener.open.return_value.__exit__=Mock(return_value=False)
        return opener,response

    def test_successful_probe(self):
        opener,response=self.response(b'{"ready":true}')
        result=probe('https://portal.example.org/health/ready/',opener=opener)
        self.assertTrue(result['ready']);self.assertGreaterEqual(result['elapsed_ms'],0)
        response.read.assert_called_once_with(4097)

    def test_invalid_probe_responses(self):
        for body,status in [(b'{"ready":false}',200),(b'{"ready":true,"ready":true}',200),(b'{"ready":1}',200),(b'html',200),(b' '*4097,200),(b'{"ready":true}',503),(b'{"ready":true,"secret":"x"}',200)]:
            opener,_=self.response(body,status)
            result=probe('https://portal.example.org/health/ready/',opener=opener)
            self.assertFalse(result['ready']);self.assertEqual(set(result),{'ready','elapsed_ms'})

    def test_probe_exception_privacy(self):
        opener=Mock();opener.open.side_effect=RuntimeError('secret')
        result=probe('https://portal.example.org/health/ready/',opener=opener)
        self.assertFalse(result['ready']);self.assertNotIn('secret',json.dumps(result))
        self.assertIsNone(NoRedirect().redirect_request(None,None,None,None,None,None))

if __name__=='__main__':unittest.main()
