"""Operator-controlled signed agent release extraction and atomic pointer switch.
POSIX only. Does not run code, install dependencies, or restart services.
"""
import argparse,json,os,stat,tempfile,shutil,zipfile
from pathlib import Path,PurePosixPath
from agent.trust import stage,version

MAX_UNPACKED=256*1024*1024

def extract(package,target):
    target=Path(target)
    with zipfile.ZipFile(package) as z:
        entries=z.infolist();total=0;seen=set()
        if not entries or len(entries)>10000:raise ValueError('Invalid release size')
        for item in entries:
            name=item.filename;path=PurePosixPath(name);mode=(item.external_attr>>16)&0xffff
            if not name or path.is_absolute() or '\\' in name or ':' in name or any(x in ('','.','..') for x in name.rstrip('/').split('/')) or name.rstrip('/') in seen:raise ValueError('Unsafe archive path')
            if stat.S_IFMT(mode) not in (0,stat.S_IFREG,stat.S_IFDIR):raise ValueError('Unsupported archive file type')
            seen.add(name.rstrip('/'));total+=item.file_size
            if total>MAX_UNPACKED:raise ValueError('Archive expansion limit exceeded')
        for item in entries:
            dest=target.joinpath(*PurePosixPath(item.filename).parts)
            if item.is_dir():dest.mkdir(parents=True,exist_ok=True);continue
            dest.parent.mkdir(parents=True,exist_ok=True)
            with z.open(item) as src,dest.open('xb') as out:shutil.copyfileobj(src,out,1024*1024)
            dest.chmod(0o600)

def switch(root,release):
    root=Path(root).resolve(strict=True);version(release);target=root/'releases'/release
    if not target.is_dir() or target.is_symlink():raise ValueError('Unknown release')
    pointer=root/'current'
    if pointer.exists() and not pointer.is_symlink():raise ValueError('Unexpected current pointer')
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        link=Path(tmp)/'next';link.symlink_to(Path('releases')/release,target_is_directory=True);os.replace(link,pointer)
    return pointer

def install(root,package,manifest,signature,key,current,activate=True):
    if os.name!='posix':raise ValueError('POSIX release switching required')
    root=Path(root);root.mkdir(mode=0o700,parents=True,exist_ok=True);releases=root/'releases';releases.mkdir(mode=0o700,exist_ok=True)
    pointer=root/'current'
    if pointer.is_symlink() and pointer.readlink()!=Path('releases')/current:raise ValueError('Current version mismatch')
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        p=Path(tmp);local_manifest=p/'manifest';
        with Path(manifest).open('rb') as f: raw=f.read(16385)
        if len(raw)>16384:raise ValueError('Manifest too large')
        local_manifest.write_bytes(raw);verified=stage(package,local_manifest,signature,key,current,p/'stage');meta=json.loads(local_manifest.read_bytes());release=meta['version']
        # Bind version to the verified filename; stage checks signed content and hash.
        if verified.name!=f'datamanone-agent-{release}.zip':raise ValueError('Release filename/version mismatch')
        target=releases/release
        if target.exists() or target.is_symlink():raise FileExistsError(target)
        unpack=p/'unpack';unpack.mkdir();extract(verified,unpack)
        if not (unpack/'agent'/'collector.py').is_file():raise ValueError('Missing agent entry point')
        os.rename(unpack,target);return switch(root,release) if activate else target

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',required=True);sub=p.add_subparsers(dest='command',required=True);a=sub.add_parser('install')
    for name in ('package','manifest','signature','public-key','current-version'):a.add_argument('--'+name,required=True)
    a=sub.add_parser('rollback');a.add_argument('--version',required=True);args=p.parse_args()
    if args.command=='install':print(install(args.root,args.package,args.manifest,args.signature,args.public_key,args.current_version))
    else:print(switch(args.root,args.version))
if __name__=='__main__':main()
