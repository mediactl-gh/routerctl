"""Shared Windows runtimes, installed on first use outside profile directories."""
import hashlib
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

DIST = Path(__file__).resolve().parents[2] / 'dist'


def _install(name, marker, populate):
    target = DIST / name
    if (target / marker).is_file():
        return target
    DIST.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=DIST, prefix=name + '-') as temp:
        stage = Path(temp) / name
        stage.mkdir()
        populate(stage)
        if not (stage / marker).is_file():
            raise RuntimeError(f'Missing {marker} after installing {name}')
        try:
            stage.rename(target)
        except FileExistsError:
            # Another profile may have completed the same download.
            if not (target / marker).is_file():
                raise RuntimeError(f'Incomplete installation in {target}. Remove it and retry.')
    return target


def _download(folder, url, digest):
    path = folder / url.rsplit('/', 1)[1]
    subprocess.run(['curl.exe', '-fsSL', '--proto', '=https', '-o', path, url], check=True)
    with path.open('rb') as stream:
        if hashlib.file_digest(stream, 'sha256').hexdigest() != digest:
            raise ValueError(f'Checksum mismatch for {path.name}')
    return path


def _extract_qemu(stage):
    # Unpack only the ARM64 emulator and DLLs, without running the system installer.
    work = stage.parent
    release = 'https://github.com/ip7z/7zip/releases/download/26.06/'
    reader = _download(work, release + '7zr.exe',
        'e80db2dad715a6c5adabe292d31ed54e11f4e9b99ca349827b50573b175891bc')
    tools = _download(work, release + '7z2606-x64.exe',
        '9b697f65ecc2d9b0152f5ee96d72dde522a7827690349d9307935dacf40f42ec')
    archive = _download(work, 'https://qemu.weilnetz.de/w64/2026/qemu-w64-setup-20261218.exe',
        '43314f79211c787b33cbee2647fd7dadeb95d805643c34613279663177a1e64a')
    subprocess.run([reader, 'e', '-y', tools, '7z.exe', '7z.dll'], cwd=work,
                   stdout=subprocess.DEVNULL, check=True)
    subprocess.run([work / '7z.exe', 'e', '-y', archive, 'qemu-system-aarch64.exe', '*.dll'],
                   cwd=stage, stdout=subprocess.DEVNULL, check=True)
    subprocess.run([stage / 'qemu-system-aarch64.exe', '--version'], timeout=60,
                   stdout=subprocess.DEVNULL, check=True)


def emulator():
    exe = 'qemu-system-aarch64.exe'
    return _install('qemu', exe, _extract_qemu) / exe


def _install_winrt(stage):
    modules = ('Devices.Enumeration', 'Devices.WiFiDirect', 'Foundation',
               'Foundation.Collections', 'Networking', 'Security.Credentials', 'Storage.Streams')
    subprocess.run([sys.executable, '-m', 'pip', 'install', '--quiet', '--no-deps', '--target', stage,
                    '--only-binary=:all:', 'typing_extensions==4.16.0', 'winrt-runtime==4.2.1',
                    *(f'winrt-Windows.{m}==4!10.0.28000.3231' for m in modules)], check=True)


def winrt():
    return _install('winrt', 'winrt/windows/devices/wifidirect/__init__.py', _install_winrt)
