import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from operations.ci_evidence import valid_repository
from operations.collect_ci_evidence import valid_endpoint, executable, retrieve, checkout_commit


class EvidenceBoundaryTests(unittest.TestCase):
    def test_repository_and_endpoint_paths(self):
        self.assertTrue(valid_repository('ManeeshNandan/DataManOne'))
        self.assertTrue(valid_repository('example/.github'))
        for value in ('../evil','./evil','example/..','example/.','example/a/b',
                      'example/a%2fb','example/a?x','example/a#x','example/a\\b',
                      'https://github.com/a/b','-evil/repo','example/'):
            self.assertFalse(valid_repository(value),value)
        prefix='repos/example/project/actions/'
        for path in ('runs/1','runs/1/attempts/1/jobs?per_page=100',
                     'runs/1/artifacts?per_page=100','artifacts/2/zip'):
            self.assertTrue(valid_endpoint(prefix+path),path)
        for path in ('runs/0','runs/01','runs/1/../2','runs/1?x=2',
                     'runs/1/attempts/2/jobs?per_page=100','artifacts/2/zip?x=1'):
            self.assertFalse(valid_endpoint(prefix+path),path)
        self.assertFalse(valid_endpoint('repos/../evil/actions/runs/1'))
        self.assertFalse(valid_endpoint('https://github.com/'+prefix+'runs/1'))

    def test_invalid_endpoint_cannot_execute_or_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'output'
            with patch('operations.collect_ci_evidence.subprocess.run') as run:
                with self.assertRaises(ValueError):
                    retrieve('repos/../evil/actions/runs/1',path,100,cwd=Path(tmp))
                run.assert_not_called()
                self.assertFalse(path.exists())

    def test_relative_executable_rejected(self):
        for value in (None,'gh','./gh'):
            with patch('operations.collect_ci_evidence.shutil.which',return_value=value):
                with self.assertRaises(ValueError):
                    executable('gh')

    def test_checkout_failure_is_validation_error(self):
        with patch('operations.collect_ci_evidence.executable',return_value='/usr/bin/git'):
            with patch('operations.collect_ci_evidence.subprocess.run',
                       side_effect=subprocess.CalledProcessError(128,['git'])):
                with self.assertRaisesRegex(ValueError,'readable Git checkout'):
                    checkout_commit(Path('/synthetic'))
