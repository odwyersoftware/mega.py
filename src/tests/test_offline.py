"""
Tests which need neither a Mega account nor network access
"""
import hashlib
import os
import re
import struct

import pytest
import requests_mock
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA

from mega import Mega
from mega.crypto import (a32_to_base64, base64_to_a32,
                         base64_url_decode, base64_url_encode, chunk_mac,
                         decrypt_key, encrypt_key, solve_hashcash, str_to_a32)
from mega.errors import RequestError

API_URL = 'https://g.api.mega.co.nz/cs'
UPLOAD_URL = 'https://upload.example'
DOWNLOAD_URL = 'https://download.example/file'
MASTER_KEY = (5, 6, 7, 8)
# Easiness 255 is the easiest challenge, about half of all prefixes solve it
CHALLENGE = '1:255:1797619975:' + base64_url_encode(bytes(range(48)))


def _node(handle, parent, name, node_type=1):
    attributes = {'n': name} if name else 'undecryptable'
    return {'h': handle, 'p': parent, 't': node_type, 'a': attributes}


@pytest.fixture
def mega():
    mega_ = Mega()
    mega_.master_key = MASTER_KEY
    mega_.root_id = 'root'
    mega_._trash_folder_node_id = 'trash'
    return mega_


@pytest.fixture
def tree(mega, mocker):
    nodes = (
        _node('root', '', 'Cloud Drive', 2),
        _node('trash', '', 'Rubbish Bin', 4),
        _node('locked', 'root', None),
        _node('lockedfile', 'root', None, 0),
        _node('a', 'root', 'A'),
        _node('aa', 'a', 'A'),
        _node('b', 'a', 'B'),
        _node('c', 'b', 'C'),
        _node('file', 'c', 'f.txt', 0),
        _node('x', 'root', 'X'),
        _node('old', 'trash', 'Old'),
        _node('oldsub', 'old', 'Sub'),
        _node('oldfile', 'oldsub', 'old.txt', 0),
    )
    mocker.patch.object(mega,
                        'get_files',
                        return_value={node['h']: node
                                      for node in nodes})


@pytest.fixture
def mkdir(mega, mocker):
    def _mkdir(name, parent_node_id):
        return {'f': [{'h': f'{parent_node_id}/{name}'}]}

    return mocker.patch.object(mega, '_mkdir', side_effect=_mkdir)


@pytest.mark.usefixtures('tree')
class TestFind:
    @pytest.mark.parametrize('path, exp_node_id', [
        ('f.txt', 'file'),
        ('A', 'a'),
        ('A/A', 'aa'),
        ('A/B', 'b'),
        ('A/B/C', 'c'),
        ('A/B/C/f.txt', 'file'),
        ('/A/B/C/f.txt', 'file'),
    ])
    def test_finds_path_at_any_depth(self, mega, path, exp_node_id):
        assert mega.find(path)[0] == exp_node_id

    @pytest.mark.parametrize('path', ['B/C', 'X/f.txt', 'nope/f.txt', 'nope'])
    def test_wrong_path_returns_none(self, mega, path):
        assert mega.find(path) is None

    def test_exclude_deleted_checks_parent_folders(self, mega):
        assert mega.find('old.txt')[0] == 'oldfile'
        assert mega.find('old.txt', exclude_deleted=True) is None
        assert mega.find('f.txt', exclude_deleted=True)[0] == 'file'


@pytest.mark.usefixtures('tree')
class TestCreateFolder:
    def test_dest_is_used_when_name_exists_elsewhere(self, mega, mkdir):
        assert mega.create_folder('A', dest='x') == {'A': 'x/A'}

    def test_sub_folder_is_created_in_its_parent(self, mega, mkdir):
        assert mega.create_folder('X/A/B') == {
            'X': 'x',
            'A': 'x/A',
            'B': 'x/A/B',
        }

    def test_existing_folders_are_reused(self, mega, mkdir):
        assert mega.create_folder('A/B/C') == {'A': 'a', 'B': 'b', 'C': 'c'}
        mkdir.assert_not_called()


class TestHashcash:
    @pytest.mark.parametrize('easiness', [192, 255])
    def test_solution_is_within_limit(self, easiness):
        token = base64_url_encode(bytes(range(48)))

        version, result_token, prefix = solve_hashcash(
            f'1:{easiness}:1797619975:{token}').split(':')

        assert (version, result_token) == ('1', token)
        digest = hashlib.sha256(
            base64_url_decode(prefix) + bytes(range(48)) * 262144).digest()
        limit = {192: 1 << 24, 255: 127 << 24}[easiness]
        assert struct.unpack('>I', digest[:4])[0] <= limit

    def test_challenge_is_answered(self, mega):
        with requests_mock.Mocker() as m:
            m.post(API_URL, [
                {
                    'status_code': 402,
                    'headers': {
                        'X-Hashcash': CHALLENGE
                    }
                },
                {
                    'json': [{
                        'ok': 1
                    }]
                },
            ])

            assert mega._api_request({'a': 'us'}) == {'ok': 1}

        first, second = m.request_history
        assert second.headers['X-Hashcash'] == solve_hashcash(CHALLENGE)
        assert second.url == first.url
        assert second.json() == first.json()

    def test_gives_up_when_never_accepted(self, mega):
        with requests_mock.Mocker() as m:
            m.post(API_URL,
                   status_code=402,
                   headers={'X-Hashcash': CHALLENGE})

            with pytest.raises(RequestError, match='not accepted'):
                mega._api_request({'a': 'us'})


class TestRetry:
    @pytest.fixture(autouse=True)
    def sleep(self, mocker):
        return mocker.patch.object(Mega._api_request.retry, 'sleep')

    def test_retries_then_succeeds(self, mega):
        with requests_mock.Mocker() as m:
            m.post(API_URL, [{'text': '-3'}, {'text': '[-3]'}, {'text': '0'}])

            assert mega._api_request({}) == 0

    def test_gives_up(self, mega, sleep):
        # Stop an endless retry from hanging the tests
        sleep.side_effect = [None] * 50
        with requests_mock.Mocker() as m:
            m.post(API_URL, text='-3')

            with pytest.raises(RequestError) as exc_info:
                mega._api_request({})

        assert exc_info.value.code == -3

    def test_retries_server_errors(self, mega):
        with requests_mock.Mocker() as m:
            m.post(API_URL, [{
                'status_code': 503,
                'text': '<html>'
            }, {
                'text': '0'
            }])

            assert mega._api_request({}) == 0

    @pytest.mark.parametrize('text', ['-9', '[-9]'])
    def test_other_errors_are_not_retried(self, mega, sleep, text):
        with requests_mock.Mocker() as m:
            m.post(API_URL, text=text)

            with pytest.raises(RequestError) as exc_info:
                mega._api_request({})

        assert exc_info.value.code == -9
        sleep.assert_not_called()


@pytest.mark.parametrize('first_byte', [0, 1, 255])
def test_login_session_id(mega, first_byte):
    key = RSA.generate(2048)

    def _mpi(number):
        size = (number.bit_length() + 7) // 8
        return struct.pack('>H', number.bit_length()) + number.to_bytes(
            size, 'big')

    private_key = b''.join(
        _mpi(int(number)) for number in (key.p, key.q, key.d, key.u))
    private_key += b'\0' * (-len(private_key) % 16)
    session_id = bytes([first_byte]) + os.urandom(42)
    message = int.from_bytes(session_id + os.urandom(254 - 43), 'big')
    password_key = (1, 2, 3, 4)

    mega._login_process(
        {
            'k':
            a32_to_base64(encrypt_key(MASTER_KEY, password_key)),
            'privk':
            a32_to_base64(encrypt_key(str_to_a32(private_key), MASTER_KEY)),
            'csid':
            base64_url_encode(_mpi(pow(message, int(key.e), int(key.n)))),
        }, password_key)

    assert mega.sid == base64_url_encode(session_id)


@pytest.mark.parametrize('size', [1, 15, 16, 17, 32, 33, 1000])
def test_chunk_mac(size):
    key, iv, chunk = os.urandom(16), os.urandom(16), os.urandom(size)
    cipher = AES.new(key, AES.MODE_ECB)
    expected = iv
    for start in range(0, size, 16):
        block = chunk[start:start + 16].ljust(16, b'\0')
        expected = cipher.encrypt(
            bytes(left ^ right for left, right in zip(expected, block)))

    assert chunk_mac(chunk, key, iv) == expected


# The first two chunks are 131072 and 262144 bytes long
@pytest.mark.parametrize('size', [
    0, 1, 16, 17, 131072, 131073, 131088, 131089, 393216, 393217
])
def test_upload_then_download(mega, tmp_path, size):
    source = tmp_path / 'source.bin'
    source.write_bytes(os.urandom(size))
    stored = {}

    def _upload_chunk(request, context):
        offset = int(request.path.rsplit('/', 1)[1])
        stored[offset] = request.body or b''
        return 'completion'

    def _api(request, context):
        command = request.json()[0]
        if command['a'] == 'u':
            return [{'p': UPLOAD_URL}]
        if command['a'] == 'p':
            stored['node'] = command['n'][0]
            return [{'f': []}]
        return [{'g': DOWNLOAD_URL, 's': size, 'at': stored['node']['a']}]

    with requests_mock.Mocker() as m:
        m.post(API_URL, json=_api)
        m.post(re.compile(UPLOAD_URL), text=_upload_chunk)
        mega.upload(str(source))

        node = stored.pop('node')
        content = b''.join(stored[offset] for offset in sorted(stored))
        stored['node'] = node
        m.get(DOWNLOAD_URL, content=content)
        key = a32_to_base64(decrypt_key(base64_to_a32(node['k']), MASTER_KEY))
        result = mega.download_url(f'https://mega.nz/#!abcdefgh!{key}',
                                   dest_path=str(tmp_path),
                                   dest_filename='result.bin')

    assert len(content) == size
    assert result.read_bytes() == source.read_bytes()


def test_url_without_key(mega):
    with pytest.raises(RequestError, match='Url key missing'):
        mega.download_url('https://mega.nz/nokey')
