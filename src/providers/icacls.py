import subprocess


def restrict(path):
    user = subprocess.check_output(['whoami', '/user', '/fo', 'csv', '/nh'], text=True)
    sid = user.strip().split(',')[-1].strip('"')
    result = subprocess.run(['icacls', str(path), '/inheritance:r', '/grant:r', f'*{sid}:F'],
                            capture_output=True)
    if result.returncode:
        raise OSError('Could not restrict access to wifi.conf')
