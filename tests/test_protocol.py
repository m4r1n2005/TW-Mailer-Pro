#!/usr/bin/env python3
"""Integration tests on loopback. The test binary links ONLY the test LDAP stub.
The real production binary is also checked for unauthenticated access denial.
"""
import concurrent.futures
import pathlib
import socket
import subprocess
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
TEST_SERVER = ROOT / 'tests/test-server'
PROD_SERVER = ROOT / 'twmailer-server'


def start(spool, binary=TEST_SERVER):
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    proc = subprocess.Popen([str(binary), str(port), str(spool)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        if proc.poll() is not None:
            raise AssertionError('Server exited during startup')
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=.2):
                return proc, port
        except OSError:
            time.sleep(.02)
    stop(proc)
    raise AssertionError('Server did not start')


def stop(proc):
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


class Peer:
    def __init__(self, port, ip='127.0.0.1'):
        self.sock = socket.create_connection(('127.0.0.1', port), timeout=10,
                                             source_address=(ip, 0))
        self.reader = self.sock.makefile('rb')
    def __enter__(self):
        return self
    def __exit__(self, *args):
        self.reader.close()
        self.sock.close()
    def send(self, raw):
        self.sock.sendall(raw)
    def line(self):
        return self.reader.readline()
    def login(self, user='alice', pw='test-password'):
        self.send(f'LOGIN\n{user}\n{pw}\n'.encode())
        return self.line()
    def send_mail(self, to, subject, body):
        self.send(f'SEND\n{to}\n{subject}\n'.encode() + body + b'.\n')
        return self.line()
    def subjects(self):
        self.send(b'LIST\n')
        count = int(self.line())
        return [self.line().rstrip(b'\n') for _ in range(count)]
    def read(self, number):
        self.send(f'READ\n{number}\n'.encode())
        result = self.line()
        if result != b'OK\n':
            return result
        lines = []
        while True:
            line = self.line()
            assert line, 'EOF before dot'
            if line == b'.\n':
                return lines
            lines.append(line)


def check(label):
    print('PASS:', label, flush=True)


with tempfile.TemporaryDirectory() as directory:
    spool = pathlib.Path(directory) / 'mail'
    proc, port = start(spool)
    try:
        for command in [b'SEND\nbob\ns\nx\n.\n', b'LIST\n', b'READ\n1\n', b'DEL\n1\n']:
            with Peer(port) as c:
                c.send(command)
                assert c.line() == b'ERR\n' and c.line() == b''
        with Peer(port) as c:
            c.send(b'QUIT\n')
            assert c.line() == b''
        check('Server enforces authentication; QUIT needs no login')
        with Peer(port) as a, Peer(port) as b:
            # Split the first command across TCP writes; then coalesce commands.
            a.send(b'LO'); time.sleep(.03); a.send(b'GIN\nalice\ntest-password\nLIST\n')
            assert a.line() == b'OK\n' and a.line() == b'0\n'
            assert b.login('bob') == b'OK\n'
            assert a.send_mail('bob', 'Hello', b'Hello Bob.\n\nLast line\n\n') == b'OK\n'
            assert a.subjects() == []
            assert b.subjects() == [b'Hello']
            assert b.read(1) == [b'alice\n', b'bob\n', b'Hello\n', b'Hello Bob.\n', b'\n', b'Last line\n', b'\n']
            assert a.send_mail('../bob', 'Invalid', b'body\n') == b'ERR\n'
            assert a.send_mail('bob', 'x'*81, b'body\n') == b'ERR\n'
            for n in ('0', '-1', '+1', '1x', '18446744073709551616', '9999'):
                assert b.read(n) == b'ERR\n'
                b.send(f'DEL\n{n}\n'.encode()); assert b.line() == b'ERR\n'
            assert a.read(1) == b'ERR\n'
            a.send(b'LOGIN\nbob\ntest-password\n'); assert a.line() == b'ERR\n'
            assert a.subjects() == []
            check('Fragmentation, coalescing, SEND/LIST/READ, exact multiline data, invalid fields, session isolation')
            # Client disconnects before the end marker; not saved.
            with Peer(port) as interrupted:
                assert interrupted.login() == b'OK\n'
                interrupted.send(b'SEND\nbob\nInterrupted\nno terminator\n')
            time.sleep(.05)
            assert b.subjects() == [b'Hello']
            check('Incomplete SEND is never stored')
            # A slow client blocks in recv; another client can continue.
            a.send(b'SEND\nbob\nSlow\n')
            assert b.subjects() == [b'Hello']
            a.send(b'finished\n.\n'); assert a.line() == b'OK\n'
            large = b'Z' * (1024*1024) + b'\n' + b'line\n'*2000
            assert a.send_mail('bob', 'Large', large) == b'OK\n'
            assert b.read(3)[3:] == [b'Z' * (1024*1024) + b'\n'] + [b'line\n']*2000
            assert a.send_mail('bob', 'Empty', b'') == b'OK\n'
            assert b.read(4) == [b'alice\n', b'bob\n', b'Empty\n']
            check('Slow client does not block another; 1 MiB line, 2000 lines, empty body')
        def concurrent_send(i):
            with Peer(port) as c:
                assert c.login('alice' if i%2 else 'charlie') == b'OK\n'
                assert c.send_mail('bob', f'Parallel {i}', f'body {i}\n'.encode()) == b'OK\n'
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            list(pool.map(concurrent_send, range(24)))
        with Peer(port) as b:
            assert b.login('bob') == b'OK\n'
            subjects = b.subjects()
            assert len(subjects) == 28 and len(set(subjects)) == 28
            assert len(list((spool/'bob').glob('*.mail'))) == 28
        check('24 simultaneous SEND operations: no lost or overwritten messages')
        result = subprocess.run([str(ROOT/'twmailer-client'), '127.0.0.1', str(port)],
            input='LOGIN\nalice\ntest-password\nSEND\nbob\nFrom client\nActual CLI\n.\nLIST\nQUIT\n',
            text=True, capture_output=True, timeout=10)
        assert result.returncode == 0 and result.stdout.count('OK\n') == 2, result.stdout
        result = subprocess.run([str(ROOT/'twmailer-client'), '127.0.0.1', str(port)],
            input='LOGIN\nbob\ntest-password\nLIST\nREAD\n1\nDEL\n1\nQUIT\n',
            text=True, capture_output=True, timeout=10)
        assert result.returncode == 0 and 'Sender: alice' in result.stdout and 'Messages: 29' in result.stdout
        check('Real terminal client LOGIN/SEND/LIST/READ/DEL/QUIT with test server')
    finally:
        stop(proc)
    proc, port = start(spool)
    try:
        with Peer(port) as b:
            assert b.login('bob') == b'OK\n'
            subjects = b.subjects()
            assert len(subjects) == 28 and b'Hello' not in subjects and b'From client' in subjects
            b.send(b'DEL\n1\n'); assert b.line() == b'OK\n'
            assert len(b.subjects()) == 27
        check('Persistent mails and deletion survive a server restart')
        # Failures are per (username, IP); service failures do not count.
        for _ in range(3):
            with Peer(port) as c: assert c.login('alice', 'test-unavailable') == b'ERR\n'
        with Peer(port) as c: assert c.login('alice') == b'OK\n'
        for _ in range(2):
            with Peer(port) as c: assert c.login('alice', 'wrong') == b'ERR\n'
        with Peer(port) as c: assert c.login('bob') == b'OK\n'
        with Peer(port, '127.0.0.2') as c: assert c.login('alice') == b'OK\n'
        check('Failure counters survive reconnect; distinct users and IPs remain separate')
    finally:
        stop(proc)
    proc, port = start(spool)
    try:
        with Peer(port) as c: assert c.login('alice', 'wrong') == b'ERR\n'
        with Peer(port) as c: assert c.login('bob') == b'ERR\n'
        with Peer(port, '127.0.0.2') as c: assert c.login('bob') == b'OK\n'
        blocks = [line.split() for line in (spool/'blacklist.txt').read_text().splitlines() if line.startswith('BLOCK ')]
        assert len(blocks) == 1 and blocks[0][1] == '127.0.0.1'
        assert 58 <= int(blocks[0][2]) - int(time.time()) <= 60
        check('Third failure (including restart) creates 60-second IP-wide login block')
    finally:
        stop(proc)
    proc, port = start(spool)
    try:
        with Peer(port) as c: assert c.login() == b'ERR\n'
        check('Active IP blacklist persists across server restart')
    finally:
        stop(proc)
    # Simulate passage of time without waiting a minute; actual expiration time
    # was checked above. This tests startup expiration, not a 60-second live wait.
    (spool/'blacklist.txt').write_text(f'BLOCK 127.0.0.1 {int(time.time())-1}\n')
    proc, port = start(spool)
    try:
        with Peer(port) as c: assert c.login() == b'OK\n'
        check('Expired blacklist is cleared at startup (simulated elapsed time)')
        def fail_login(_):
            with Peer(port) as c: assert c.login('alice', 'wrong') == b'ERR\n'
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(fail_login, range(8)))
        with Peer(port) as c: assert c.login('bob') == b'ERR\n'
        assert (spool/'blacklist.txt').read_text().count('BLOCK 127.0.0.1 ') == 1
        check('Concurrent failed attempts create one block, no login race')
    finally:
        stop(proc)
    # Separate spool for mixed operations so previous assertions stay deterministic.
    proc, port = start(pathlib.Path(directory)/'mixed')
    try:
        with Peer(port) as a:
            assert a.login() == b'OK\n'
            for i in range(20):
                assert a.send_mail('bob', f'Initial {i}', b'text\n') == b'OK\n'
        def mixed(i):
            with Peer(port) as c:
                assert c.login('alice' if i%4 == 0 else 'bob') == b'OK\n'
                if i%4 == 0:
                    assert c.send_mail('bob', f'New {i}', b'text\n') == b'OK\n'
                elif i%4 == 1:
                    subjects = c.subjects()
                    assert all(s.startswith((b'Initial ', b'New ')) for s in subjects)
                elif i%4 == 2:
                    message = c.read(1)
                    assert isinstance(message, list) and message[0:2] == [b'alice\n', b'bob\n']
                else:
                    c.send(b'DEL\n1\n'); assert c.line() == b'OK\n'
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            list(pool.map(mixed, range(40)))
        with Peer(port) as b:
            assert b.login('bob') == b'OK\n'
            assert len(b.subjects()) == 20
        check('40 mixed concurrent SEND/LIST/READ/DEL operations preserve consistent storage')
    finally:
        stop(proc)
    # The real LDAP-linked executable never accepts an empty password; no FH
    # network or credentials are needed to verify this local failure path.
    proc, port = start(pathlib.Path(directory)/'prod', PROD_SERVER)
    try:
        with Peer(port) as c:
            assert c.login('alice', '') == b'ERR\n'
            c.send(b'LIST\n'); assert c.line() == b'ERR\n'
        check('Production LDAP-linked executable denies empty password and unauthorized LIST')
    finally:
        stop(proc)
print('All local integration tests passed. Real FH LDAP success remains unverified.')
