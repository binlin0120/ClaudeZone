"""Build and verify the Windows installer from a clean checkout."""
import hashlib
import json
import logging
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / '.cache'
SDK = Path(os.getenv('ZONE_SDK_DIR', r'C:\Program Files\dotnet'))


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest().upper()


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT).strip()


def run(*args):
    logging.info('Running %s', args[0])
    subprocess.run(args, cwd=ROOT, check=True)


def write_update_manifest(path, setup, version, digest):
    # Upload alongside the executable and .sha256 on the same vX.Y.Z release.
    tag = 'v' + version
    data = {
        'tag_name': tag, 'draft': False, 'prerelease': False,
        'body': '请查看发布页了解本次更新内容。',
        'assets': [{'name': setup.name, 'state': 'uploaded', 'size': setup.stat().st_size,
                    'digest': 'sha256:' + digest.lower(),
                    'browser_download_url': f'https://github.com/binlin0120/ClaudeZone/releases/download/{tag}/{setup.name}'}],
    }
    with path.open('x', encoding='utf-8') as output:
        json.dump(data, output, ensure_ascii=False, indent=2)


def release():
    version = ET.parse(ROOT/'src/Directory.Build.props').findtext('.//Version')
    name = f'ClaudeZone-{version}-win-x64'
    folder = ROOT/'dist'/name
    setup = ROOT/'dist'/f'ClaudeZone-Setup-{version}-win-x64.exe'
    checksum = setup.with_suffix('.exe.sha256')
    manifest = ROOT/'dist'/f'v{version}'/'ClaudeZone-update.json'
    rev = git('rev-parse', '--short=8', 'HEAD').decode('ascii')
    os.environ.update(DOTNET_ROOT=str(SDK), DOTNET_ROOT_X64=str(SDK),
                      DOTNET_CLI_HOME=str(CACHE/'dotnet-home'), NUGET_PACKAGES=str(CACHE/'nuget'),
                      DOTNET_CLI_TELEMETRY_OPTOUT='1', PYTHONUTF8='1')
    if git('status','--porcelain') or any(p.exists() for p in [folder,setup,checksum,manifest,CACHE/('staging-'+name)]):
        raise RuntimeError('Commit changes and use an empty release destination')
    run('pwsh','-NoProfile','-File','scripts/build-r7.5.ps1','-TargetName',name,'-DotnetExe',SDK/'dotnet.exe')
    with tempfile.TemporaryDirectory(dir=CACHE, prefix='setup-') as tmp:
        work = Path(tmp)
        archive = work/'package.zip'
        with zipfile.ZipFile(archive,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=2) as z:
            for f in sorted(folder.rglob('*')):
                if not f.is_file():
                    continue
                rel = f.relative_to(folder).as_posix()
                if (f.suffix.lower() in {'.py','.pyc','.pdb','.log','.dpapi','.lnk','.zip'} or
                        rel.startswith('host73/') or 'ClaudeZone.Tests' in rel or 'ClaudeZone.UiTests' in rel):
                    raise ValueError(f'Unexpected customer file: {rel}')
                z.write(f, 'ClaudeZone/'+rel)
        run(SDK/'dotnet.exe','publish','src/ClaudeZone.Setup','-c','Release','--source',CACHE/'nuget',
            '-p:NuGetAudit=false','-p:UseSharedCompilation=false',f'-p:SourceRevisionId={rev}',
            f'-p:PackageZip={archive}',f'-p:PackageHash={sha(archive)}','-o',work/'out')
        exe = work/'out/ClaudeZone.Setup.exe'
        install = work/'install'
        run(exe, '--install', install)
        run(exe, '--install', install)
        run(exe, '--verify', install)
        target = install/f'ClaudeZone-{version}'
        run(target/'ClaudeZone.Cli.exe', 'desktop-check')
        if sha(target/'使用说明.txt') != sha(ROOT/'docs/ClaudeZone-使用说明.md'):
            raise RuntimeError('Manual mismatch')
        if git('status','--porcelain') or git('rev-parse','--short=8','HEAD').decode('ascii') != rev:
            raise RuntimeError('Source changed during build')
        exe.rename(setup)
        digest = sha(setup)
        with checksum.open('x',encoding='ascii') as out:
            out.write(f'{digest}  {setup.name}\n')
        manifest.parent.mkdir(exist_ok=True)
        write_update_manifest(manifest, setup, version, digest)
        logging.info('PASS %s %s',setup,digest)


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO,format='%(message)s')
    try:
        release()
    except Exception:
        logging.exception('Release failed')
        sys.exit(1)
