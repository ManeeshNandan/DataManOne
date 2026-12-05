"""Optional Windows SCM wrapper. Install under a dedicated, restricted account.
No secrets on the command line. Config JSON and working directory must be ACL-protected.
"""
import json, os, sys, subprocess  # nosec B404 - local service launch only
from pathlib import Path


def launch_spec(config, root):
    if not isinstance(config, dict) or set(config) - {'server','logs','format','spool','ca','interval','env'}:
        raise ValueError('Unexpected service configuration')
    from urllib.parse import urlsplit
    url = urlsplit(config['server'])
    if url.scheme != 'https' or not url.hostname or url.username or url.password or url.query or url.fragment:
        raise ValueError('Verified HTTPS required')
    for name in ('logs','spool','ca'):
        if not isinstance(config[name],str) or not Path(config[name]).is_absolute():
            raise ValueError('Absolute file paths required')
    interval = config.get('interval',10)
    if type(interval) is not int or not 1 <= interval <= 3600:
        raise ValueError('Invalid collection interval')
    env = config.get('env',{})
    if not isinstance(env,dict) or set(env)-{'DMO_AGENT_TOKEN','DMO_AGENT_CERT','DMO_AGENT_KEY'} or not env.get('DMO_AGENT_TOKEN') or any(not isinstance(v,str) or not v or '\x00' in v for v in env.values()):
        raise ValueError('Invalid agent credentials')
    if bool(env.get('DMO_AGENT_CERT')) != bool(env.get('DMO_AGENT_KEY')): raise ValueError('Certificate and key must be paired')
    if any(not Path(env[k]).is_absolute() for k in ('DMO_AGENT_CERT','DMO_AGENT_KEY') if k in env):raise ValueError('Absolute certificate paths required')
    from agent.enterprise_parsers import FORMATS
    if config['format'] not in ('pg-json','pg-csv','mysql-json','normalized',*FORMATS):raise ValueError('Unknown audit format')
    python = str(Path(sys.base_prefix)/'python.exe') if os.name == 'nt' else sys.executable
    argv=[python,'-m','agent.collector','--server',config['server'],'--logs',config['logs'],'--format',config['format'],'--spool',config['spool'],'--ca',config['ca'],'--interval',str(interval)]
    # Do not inherit stale agent credentials from the service environment.
    child_env={k:v for k,v in os.environ.items() if k not in ('DMO_AGENT_TOKEN','DMO_AGENT_CERT','DMO_AGENT_KEY','PYTHONPATH','PYTHONHOME')}
    child_env.update(env);child_env['PYTHONUNBUFFERED']='1'
    return argv,child_env,str(Path(root).resolve())


if os.name == "nt":
    import servicemanager, win32event, win32service, win32serviceutil
    class AgentService(win32serviceutil.ServiceFramework):
        _svc_name_='DataManOneAgent'
        _svc_display_name_='DataManOne Audit Collector'
        def __init__(self,args):
            super().__init__(args);self.stop=win32event.CreateEvent(None,0,0,None)
        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING);win32event.SetEvent(self.stop)
        def SvcDoRun(self):
            child=None
            try:
                root=Path(__file__).resolve().parent.parent
                if str(root) not in sys.path: sys.path.insert(0,str(root))
                config_path=Path(os.environ.get('ProgramData',r'C:\ProgramData'))/'DataManOne'/'agent.json'
                if config_path.stat().st_size>65536:raise ValueError('Configuration too large')
                argv,env,cwd=launch_spec(json.loads(config_path.read_text(encoding='utf-8')),root)
                child=subprocess.Popen(argv,env=env,cwd=cwd,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,shell=False)  # nosec B603 - reviewed local argv, no shell
                while win32event.WaitForSingleObject(self.stop,1000)==win32event.WAIT_TIMEOUT:
                    if child.poll() is not None:raise RuntimeError('Collector exited')
            except Exception as exc:
                servicemanager.LogErrorMsg('DataManOne collector stopped: '+type(exc).__name__)
                raise
            finally:
                if child and child.poll() is None:
                    child.terminate()
                    try:child.wait(timeout=15)
                    except subprocess.TimeoutExpired:child.kill();child.wait()

def main():
    if os.name != "nt": raise RuntimeError("Windows only")
    win32serviceutil.HandleCommandLine(AgentService)

if __name__=="__main__":main()
