"""Limited source checks and optional scanner evidence; never an independent VAPT."""
import argparse
import ast
import importlib.util
import json
import os
from pathlib import Path
import subprocess  # nosec B404 - local operator or fixed validation commands only
import sys
from operations.validate_release import lab_environment
from operations.release import SKIP_DIRS


def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return dotted(node.value) + '.' + node.attr
    return ''


def source_checks(root):
    """Deliberately narrow AST heuristics. Aliases, dynamic calls and dataflow are not analysed."""
    findings = []
    count = 0
    root = Path(root)
    files = []
    for directory, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS | {'tests', 'migrations'} and not (Path(directory)/d).is_symlink())
        files.extend(Path(directory)/n for n in sorted(names) if n.endswith('.py') and n!='tests.py' and not (Path(directory)/n).is_symlink())
    for file in files:
        rel = file.relative_to(root)
        tree = ast.parse(file.read_text(encoding='utf-8'), filename=str(rel))
        count += 1
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = dotted(node.func)
            kw = {k.arg:k.value for k in node.keywords if k.arg}
            def flag(key, value):
                return isinstance(kw.get(key), ast.Constant) and kw[key].value is value
            rule = None
            if name in ('eval','exec','builtins.eval','builtins.exec'):
                rule = 'dynamic-code-execution'
            elif name in ('pickle.load','pickle.loads','dill.load','dill.loads'):
                rule = 'unsafe-deserialization-review'
            elif name.startswith('subprocess.') and flag('shell', True):
                rule = 'shell-execution'
            elif flag('verify', False) and name.startswith(('requests.','httpx.')):
                rule = 'tls-verification-disabled'
            elif name == 'ssl._create_unverified_context':
                rule = 'unverified-tls-context'
            elif name in ('yaml.unsafe_load','yaml.unsafe_load_all'):
                rule = 'unsafe-yaml'
            if rule:
                findings.append({'file':rel.as_posix(),'line':node.lineno,'rule':rule})
    return {'gate':'limited_ast_review','status':'findings' if findings else 'passed','files':count,'findings':findings,
            'scope':'Selected literal call patterns only; not a comprehensive static security analysis.'}


def scanner(module, args, root, env, timeout):
    if importlib.util.find_spec(module) is None:
        return {'gate':module,'status':'blocked','reason':'Scanner package unavailable'}
    try:
        result = subprocess.run([sys.executable,'-m',module,*args],cwd=root,env=env,timeout=timeout,check=False)  # nosec B603 - reviewed local argv, no shell
    except (OSError,subprocess.TimeoutExpired):
        return {'gate':module,'status':'blocked','reason':'Scanner could not finish'}
    return {'gate':module,'status':'passed' if result.returncode==0 else 'review_required','returncode':result.returncode}


def run(root, out, timeout=300, online=False):
    # Require a fresh output directory; never overwrite existing evidence.
    out = Path(out).absolute()
    out.mkdir(mode=0o700, exist_ok=False)
    env = lab_environment(os.environ, out)
    results = [source_checks(root)]
    results.append(scanner('bandit',['-r','agent','addons','config','dam','engine','enterprise','governance','operations','wire','-x','dam/tests.py,dam/migrations','-f','json','-o',str(out/'bandit.json')],root,env,timeout))
    if online:
        results.append(scanner('pip_audit',['--strict','--format','json','--output',str(out/'pip-audit.json')],root,env,timeout))
    else:
        results.append({'gate':'pip_audit','status':'not_run','reason':'Requires explicit --online and advisory service access'})
    results.append({'gate':'independent_vapt','status':'not_run','reason':'Independent authorised lab assessment required'})
    report = {'scope':'Local source checks and optional scanners; not production approval','gates':results,'production_approved':False}
    with (out/'security-review.json').open('x',encoding='utf-8') as f:
        json.dump(report,f,indent=2)
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out',required=True)
    p.add_argument('--online',action='store_true',help='Permit dependency advisory network queries')
    p.add_argument('--timeout',type=int,default=300)
    args=p.parse_args()
    if not 10<=args.timeout<=1800:p.error('Timeout must be 10–1800 seconds')
    report=run(Path(__file__).resolve().parents[1],args.out,args.timeout,args.online)
    return 0 if all(x['status']=='passed' for x in report['gates'] if x['gate']!='independent_vapt') else 1


if __name__=='__main__':
    sys.exit(main())
