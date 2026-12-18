"""
Tests of complete operations, against an in memory stand-in for Mega
"""
import errno
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

import pytest
import requests_mock
from Crypto.Cipher import AES

from mega import Mega
from mega.crypto import (a32_to_base64, a32_to_str, base64_to_a32,
                         base64_url_encode, decrypt_key, encrypt_attr,
                         encrypt_key, str_to_a32, unpack_file_key)
from mega.errors import RequestError, ValidationError

from .fake_server import FakeServer, STORAGE_URL

EMAIL = 'someone@example.com'
MASTER_KEY = (5, 6, 7, 8)
WRONG_KEY = 'A' * 43


@pytest.fixture
def server():
    server_ = FakeServer()
    with requests_mock.Mocker() as mocker:
        server_.start(mocker)
        server_.mocker = mocker
        yield server_


@pytest.fixture
def mega(server):
    return Mega().login()


@pytest.fixture
def source(tmp_path):
    path = tmp_path / 'source.txt'
    path.write_bytes(os.urandom(1000))
    return path


@pytest.fixture
def downloads(tmp_path, monkeypatch):
    """
    Empty folder to download to, next to an also empty one for temp files
    """
    temp_path = tmp_path / 'temp'
    temp_path.mkdir()
    monkeypatch.setattr(tempfile, 'tempdir', str(temp_path))
    path = tmp_path / 'downloads'
    path.mkdir()
    return path


def _add_user(server, password_key, user_hash, **fields):
    challenge = (1, 2, 3, 4)
    server.users[EMAIL] = {
        'k':
        a32_to_base64(encrypt_key(MASTER_KEY, password_key)),
        'tsid':
        a32_to_base64(challenge + encrypt_key(challenge, MASTER_KEY)),
        'uh':
        user_hash,
        **fields,
    }


def _public_url(mega, source):
    return mega.get_upload_link(mega.upload(str(source)))


class TestLogin:
    def test_guest(self, server, mega):
        mega.get_files()

        assert server.sid == [mega.sid.lower()]
        assert (mega.root_id, mega.inbox_id,
                mega.trashbin_id) == ('rootnode', 'inboxnod', 'trashnod')

    def test_guest_key_is_random(self, mega):
        assert len(set(mega.master_key)) == 4

    # Keys and hashes made by a port of the login code in Mega's own SDK
    @pytest.mark.parametrize('password, password_key, user_hash', [
        ('correct horse battery staple', '57d978ef82e99ea50ab00045e8614d7b',
         '_k5UtaPwK-A'),
        ('café crème', '5e6f0b018eeff0ea6710efff182c0775', 'jaDAw3D_tlc'),
        ('zażółć gęślą jaźń', '27d067d78791c647d57b44c3827a227b',
         'YLFaHtk5PPA'),
        ('pass\N{GRINNING FACE}word', 'f186c3ea6449b6f0f4cc70728760b749',
         'SwZeXL33r-o'),
    ])
    def test_v1_account(self, server, password, password_key, user_hash):
        _add_user(server, str_to_a32(bytes.fromhex(password_key)), user_hash)

        mega = Mega().login(EMAIL, password)

        assert mega.master_key == MASTER_KEY
        assert mega.sid == server.users[EMAIL]['tsid']

    @pytest.fixture
    def v2_user(self, server):
        salt = bytes(range(16))
        key = hashlib.pbkdf2_hmac('sha512', 'zażółć'.encode(), salt, 100000,
                                  32)
        _add_user(server,
                  str_to_a32(key[:16]),
                  base64_url_encode(key[16:]),
                  salt=base64_url_encode(salt))

    @pytest.mark.usefixtures('v2_user')
    def test_v2_account(self):
        mega = Mega().login(EMAIL.upper(), 'zażółć')

        assert mega.master_key == MASTER_KEY
        assert mega.sid

    @pytest.mark.usefixtures('v2_user')
    def test_wrong_password(self):
        with pytest.raises(RequestError) as exc_info:
            Mega().login(EMAIL, 'wrong')

        assert exc_info.value.code == -9

    @pytest.mark.usefixtures('v2_user')
    def test_two_factor_code(self, server):
        server.users[EMAIL]['mfa'] = '012345'

        assert Mega().login(EMAIL, 'zażółć', mfa_code='012345').sid
        with pytest.raises(RequestError) as exc_info:
            Mega().login(EMAIL, 'zażółć')

        assert exc_info.value.code == -26


class TestFiles:
    @pytest.mark.parametrize('ensure_ascii', [True, False])
    def test_names_are_unicode(self, server, mega, ensure_ascii):
        # Mega's own apps do not escape the names, this library does
        key = (1, 2, 3, 4)
        attributes = 'MEGA' + json.dumps({'n': 'żółć.txt'},
                                         ensure_ascii=ensure_ascii)
        attributes = attributes.encode()
        attributes += b'\0' * (-len(attributes) % 16)
        cipher = AES.new(a32_to_str(key), AES.MODE_CBC, b'\0' * 16)
        encrypted_attributes = base64_url_encode(cipher.encrypt(attributes))
        encrypted_key = a32_to_base64(encrypt_key(key, mega.master_key))
        server.add_node('somefile', 'rootnode', 1, encrypted_attributes,
                        encrypted_key)

        assert mega.find('żółć.txt')[0] == 'somefile'

    def test_files_shared_by_another_user(self, server, mega):
        def _encrypt(name, key):
            attributes = encrypt_attr({'n': name}, key[:4])
            return base64_url_encode(attributes)

        share_key, folder_key = (9, 8, 7, 6), (1, 2, 3, 4)
        file_key = (1, 2, 3, 4, 5, 6, 7, 8)
        folder = server.add_node('folder12', 'elsewher', 1,
                                 _encrypt('Shared', folder_key))
        folder.update({
            'u': 'other',
            'su': 'other',
            'sk': a32_to_base64(encrypt_key(share_key, mega.master_key)),
            'k': 'folder12:' + a32_to_base64(
                encrypt_key(folder_key, share_key)),
        })
        file = server.add_node(
            'file1234', 'folder12', 0,
            _encrypt('f.txt', unpack_file_key(file_key)[0]))
        file.update({
            'u': 'other',
            'k': 'folder12:' + a32_to_base64(encrypt_key(file_key, share_key)),
        })

        files = mega.get_files()

        assert files['folder12']['a'] == {'n': 'Shared'}
        assert files['file1234']['a'] == {'n': 'f.txt'}
        assert files['file1234']['key'] == file_key

    def test_rename(self, mega, source):
        mega.upload(str(source))

        mega.rename(mega.find('source.txt'), 'żółć.txt')

        assert mega.find('source.txt') is None
        assert mega.find('żółć.txt')

    def test_move(self, server, mega, source):
        folder_id = mega.create_folder('A/B')['B']
        mega.upload(str(source))
        file_id = mega.find('source.txt')[0]

        for target, parent_id in ((folder_id, folder_id), (2, 'rootnode'),
                                  (mega.find('A/B'), folder_id)):
            mega.move(file_id, target)
            assert server.nodes[file_id]['p'] == parent_id

        assert list(mega.get_files_in_node(folder_id)) == [file_id]

    def test_upload_to_folder_with_other_name(self, server, mega, source):
        folder_id = mega.create_folder('A')['A']

        mega.upload(str(source), dest=folder_id, dest_filename='b.txt')

        assert mega.find('A/b.txt')[1]['p'] == folder_id

    def test_delete_then_empty_trash(self, server, mega, source):
        assert mega.empty_trash() is None
        mega.upload(str(source))
        mega.upload(str(source), dest_filename='kept.txt')
        file_id = mega.find('source.txt')[0]

        mega.delete(file_id)
        assert list(mega.get_files_in_node(4)) == [file_id]
        assert mega.empty_trash() == 0

        assert mega.get_files_in_node(4) == {}
        assert mega.find('kept.txt')

    def test_destroy(self, server, mega, source):
        mega.upload(str(source))
        file_id = mega.find('source.txt')[0]

        mega.destroy(file_id)

        assert file_id not in server.nodes

    def test_delete_and_destroy_url(self, server, mega, source):
        url = _public_url(mega, source)
        file_id = mega.find('source.txt')[0]

        mega.delete_url(url)
        assert server.nodes[file_id]['p'] == 'trashnod'

        mega.destroy_url(url)
        assert file_id not in server.nodes


class TestDownload:
    @pytest.mark.parametrize('to_path', [str, Path])
    def test_own_file(self, mega, source, downloads, to_path):
        mega.upload(str(source))

        result = mega.download(mega.find('source.txt'), to_path(downloads))

        assert result == downloads / 'source.txt'
        assert result.read_bytes() == source.read_bytes()
        assert os.listdir(tempfile.gettempdir()) == []

    def test_to_current_folder(self, mega, source, downloads, monkeypatch):
        monkeypatch.chdir(downloads)
        mega.upload(str(source))

        mega.download(mega.find('source.txt'))

        assert os.listdir(str(downloads)) == ['source.txt']

    def test_to_other_disk(self, mega, source, downloads, mocker):
        mega.upload(str(source))
        # Files are copied, not renamed, when the temp folder is on another
        # disk than the destination
        mocker.patch('os.rename',
                     side_effect=OSError(errno.EXDEV, 'Cross-device link'))

        result = mega.download(mega.find('source.txt'), str(downloads))

        assert result.read_bytes() == source.read_bytes()

    @pytest.mark.parametrize('name', ['../out.txt', '/out.txt', 'a/../../out'])
    def test_remote_name_stays_in_folder(self, mega, source, downloads, name):
        mega.upload(str(source), dest_filename=name)
        before = set(os.listdir(str(downloads.parent)))
        file = list(mega.get_files().items())[-1]

        result = mega.download(file, str(downloads))

        assert result.parent == downloads
        assert os.listdir(str(downloads)) == [result.name]
        assert set(os.listdir(str(downloads.parent))) == before

    @pytest.mark.parametrize('name', ['.', '..'])
    def test_unusable_remote_name(self, mega, source, downloads, name):
        mega.upload(str(source), dest_filename=name)
        file = list(mega.get_files().items())[-1]

        with pytest.raises(RequestError, match='dest_filename'):
            mega.download(file, str(downloads))

        assert mega.download(file, str(downloads), 'good.txt').exists()

    def test_file_not_found(self, mega):
        with pytest.raises(ValidationError, match='not found'):
            mega.download(mega.find('missing.txt'))

    @pytest.mark.parametrize('response, exc_type, message', [
        ({
            'status_code': 509
        }, RequestError, 'quota exceeded'),
        ({
            'status_code': 404
        }, RequestError, '404'),
        ({
            'content': b'x' * 1000
        }, ValueError, 'Mismatched mac'),
        ({
            'content': b'short'
        }, ValueError, 'Mismatched mac'),
    ])
    def test_failure_leaves_no_files(self, server, mega, source, downloads,
                                     response, exc_type, message):
        mega.upload(str(source))
        file = mega.find('source.txt')
        server.mocker.get(re.compile(STORAGE_URL), **response)

        with pytest.raises(exc_type, match=message):
            mega.download(file, str(downloads))

        assert os.listdir(str(downloads)) == []
        assert os.listdir(tempfile.gettempdir()) == []


@pytest.mark.parametrize('response, message', [
    ({
        'text': '-4'
    }, 'ERATELIMIT'),
    ({
        'status_code': 503
    }, '503'),
])
def test_upload_failure(server, mega, source, response, message):
    server.mocker.post(re.compile(STORAGE_URL), **response)

    with pytest.raises(RequestError, match=message):
        mega.upload(str(source))

    assert mega.find('source.txt') is None


class TestPublicLinks:
    def test_link_formats(self, mega, source, downloads):
        url = _public_url(mega, source)
        handle, key = url.split('#!')[1].split('!')
        assert mega.get_link(mega.find('source.txt')) == url

        for url in (url, f'https://mega.nz/#!{handle}!{key}',
                    f'https://mega.nz/file/{handle}#{key}'):
            assert mega.get_public_url_info(url) == {
                'size': 1000,
                'name': 'source.txt'
            }
            result = mega.download_url(url, str(downloads))
            assert result.read_bytes() == source.read_bytes()

    def test_import(self, mega, source, downloads):
        url = _public_url(mega, source)
        folder_id = mega.create_folder('A')['A']

        mega.import_public_url(url, dest_name='b.txt')
        mega.import_public_url(url, dest_node=mega.find('A')[1])

        assert mega.find('b.txt')[1]['p'] == 'rootnode'
        assert mega.find('A/source.txt')[1]['p'] == folder_id
        result = mega.download(mega.find('b.txt'), str(downloads))
        assert result.read_bytes() == source.read_bytes()

    @pytest.mark.parametrize('key, message', [(WRONG_KEY, 'key is wrong'),
                                              ('tooshort', 'not valid'),
                                              ('A' * 41, 'not valid')])
    def test_wrong_key(self, mega, source, downloads, key, message):
        url = _public_url(mega, source).rsplit('!', 1)[0] + f'!{key}'

        with pytest.raises(RequestError, match=message):
            mega.download_url(url, str(downloads))
        with pytest.raises(RequestError, match=message):
            mega.import_public_url(url)

        assert os.listdir(str(downloads)) == []

    @pytest.mark.parametrize('url', [
        'https://mega.nz/#F!WlVl1CbZ!M3wmhwZDENMNUJoBsdzFng',
        'https://mega.nz/folder/WlVl1CbZ#M3wmhwZDENMNUJoBsdzFng',
        'https://mega.nz/folder/WlVl1CbZ#M3wmhwZDENMNUJoBsdzFng/file/abcdefgh',
    ])
    def test_folder_links_are_refused(self, mega, url):
        with pytest.raises(RequestError, match='folders are not supported'):
            mega.download_url(url)

    @pytest.mark.parametrize('url', [
        'https://mega.nz/file/WlVl1CbZ',
        'https://mega.nz/#!WlVl1CbZ',
    ])
    def test_link_without_key(self, mega, url):
        with pytest.raises(RequestError, match='Url key missing'):
            mega.download_url(url)


class TestExport:
    def test_folder(self, server, mega):
        folder_id = mega.create_folder('A/B')['B']
        node_key = mega.find('A/B')[1]['key']

        url = mega.export('A/B')

        prefix, public_handle, share_key = url.split('!')
        assert prefix == 'https://mega.co.nz/#F'
        assert server.public_handles[public_handle] == folder_id
        # The key in the link opens the folder
        shared_node_key = server.nodes[folder_id]['k'].split(':')[-1]
        assert decrypt_key(base64_to_a32(shared_node_key),
                           base64_to_a32(share_key)) == node_key
        # Exporting it again does not change the link
        assert mega.export(node_id=folder_id) == url
        assert len(server.shares) == 1

    def test_file(self, mega, source, downloads):
        mega.upload(str(source))

        url = mega.export('source.txt')

        assert mega.export(node_id=mega.find('source.txt')[0]) == url
        assert mega.download_url(
            url, str(downloads)).read_bytes() == source.read_bytes()

    def test_not_found(self, mega):
        with pytest.raises(ValidationError, match='not found'):
            mega.export('missing')


class TestAccountDetails:
    def test_user_and_balance(self, mega):
        assert mega.get_user() == {'u': 'user1234567'}
        assert mega.get_balance() == [['1.00', 'EUR']]

    def test_storage(self, mega):
        assert mega.get_quota() == 20 * 1024
        assert mega.get_storage_space() == {
            'used': 3 * 1024**3,
            'total': 20 * 1024**3
        }
        assert mega.get_storage_space(kilo=True)['used'] == 3 * 1024**2
        assert mega.get_storage_space(mega=True)['used'] == 3 * 1024
        assert mega.get_storage_space(giga=True)['used'] == 3
        with pytest.raises(ValueError):
            mega.get_storage_space(giga=True, mega=True)

    def test_contacts(self, server, mega):
        mega.add_contact(EMAIL)
        mega.remove_contact(EMAIL)

        assert server.contacts == [(EMAIL, '1'), (EMAIL, '0')]

    def test_contact_with_bad_address(self, server, mega):
        with pytest.raises(ValidationError, match='valid email'):
            mega.add_contact('not-an-email')

        assert server.contacts == []
