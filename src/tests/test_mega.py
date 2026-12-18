"""
Tests against the real Mega service

They use the account in the EMAIL and PASS environment variables, or a
temporary guest account when those are not set.
"""
import random
from pathlib import Path
import os

import pytest

from mega import Mega

TEST_PUBLIC_URL = (
    'https://mega.nz/#!hYVmXKqL!r0d0-WRnFwulR_shhuEDwrY1Vo103-am1MyUy8oV6Ps')
needs_account = pytest.mark.skipif('EMAIL' not in os.environ,
                                   reason='Mega does not let guests share')


@pytest.fixture
def folder_name():
    return 'mega.py_testfolder_{0}'.format(random.random())


@pytest.fixture
def mega(folder_name):
    mega_ = Mega()
    mega_.login(email=os.environ.get('EMAIL'),
                password=os.environ.get('PASS'))
    created_nodes = mega_.create_folder(folder_name)
    yield mega_
    node_id = next(iter(created_nodes.values()))
    mega_.destroy(node_id)


@pytest.fixture
def uploaded_file(mega, folder_name):
    folder = mega.find(folder_name)
    dest_node_id = folder[1]['h']
    mega.upload(__file__, dest=dest_node_id, dest_filename='test.py')
    path = f'{folder_name}/test.py'
    return mega.find(path)


def test_mega(mega):
    assert isinstance(mega, Mega)


def test_login(mega):
    assert isinstance(mega, Mega)


def test_get_user(mega):
    resp = mega.get_user()
    assert isinstance(resp, dict)


def test_get_quota(mega):
    resp = mega.get_quota()
    assert isinstance(int(resp), int)


def test_get_storage_space(mega):
    resp = mega.get_storage_space(mega=True)
    assert isinstance(resp, dict)


def test_get_files(mega):
    files = mega.get_files()
    assert isinstance(files, dict)


@needs_account
def test_get_link(mega, uploaded_file):
    link = mega.get_link(uploaded_file)
    assert isinstance(link, str)


@needs_account
class TestExport:
    def test_export_folder(self, mega, folder_name):
        public_url = None
        for _ in range(2):
            result_public_share_url = mega.export(folder_name)

            if not public_url:
                public_url = result_public_share_url
            assert result_public_share_url.startswith('https://mega.co.nz/#F!')
            assert result_public_share_url == public_url

    def test_export_folder_within_folder(self, mega, folder_name):
        folder_path = Path(folder_name) / 'subdir' / 'anothersubdir'
        mega.create_folder(name=folder_path)

        result_public_share_url = mega.export(path=folder_path)

        assert result_public_share_url.startswith('https://mega.co.nz/#F!')

    def test_export_folder_using_node_id(self, mega, folder_name):
        node_id = mega.find(folder_name)[0]

        result_public_share_url = mega.export(node_id=node_id)

        assert result_public_share_url.startswith('https://mega.co.nz/#F!')

    def test_export_single_file(self, mega, folder_name):
        # Upload a single file into a folder
        folder = mega.find(folder_name)
        dest_node_id = folder[1]['h']
        mega.upload(__file__, dest=dest_node_id, dest_filename='test.py')
        path = f'{folder_name}/test.py'
        assert mega.find(path)

        for _ in range(2):
            result_public_share_url = mega.export(path)

            assert result_public_share_url.startswith('https://mega.co.nz/#!')


def test_import_public_url(mega):
    resp = mega.import_public_url(TEST_PUBLIC_URL)
    file_handle = mega.get_id_from_obj(resp)
    resp = mega.destroy(file_handle)
    assert isinstance(resp, int)


class TestCreateFolder:
    def test_create_folder(self, mega, folder_name):
        folder_names_and_node_ids = mega.create_folder(folder_name)

        assert isinstance(folder_names_and_node_ids, dict)
        assert len(folder_names_and_node_ids) == 1

    def test_create_folder_with_sub_folders(self, mega, folder_name, mocker):
        folder_names_and_node_ids = mega.create_folder(
            name=(Path(folder_name) / 'subdir' / 'anothersubdir'))

        assert len(folder_names_and_node_ids) == 3
        assert folder_names_and_node_ids == {
            folder_name: mocker.ANY,
            'subdir': mocker.ANY,
            'anothersubdir': mocker.ANY,
        }


class TestFind:
    def test_find_file(self, mega, folder_name):
        folder = mega.find(folder_name)
        assert folder
        dest_node_id = folder[1]['h']
        mega.upload(__file__, dest=dest_node_id, dest_filename='test.py')
        file1 = mega.find(f'{folder_name}/test.py')
        assert file1

        dest_node_id2 = mega.create_folder('new_folder',
                                           dest=dest_node_id)['new_folder']
        mega.upload(__file__, dest=dest_node_id2, dest_filename='test.py')

        file2 = mega.find(f'{folder_name}/new_folder/test.py')
        assert file2
        # Check that the correct test.py was found
        assert file1 != file2

    def test_path_not_found_returns_none(self, mega):
        assert mega.find('not_found') is None

    def test_exclude_deleted_files(self, mega, folder_name):
        folder_node_id = mega.find(folder_name)[0]
        assert mega.find(folder_name)

        mega.delete(folder_node_id)

        assert mega.find(folder_name)
        assert not mega.find(folder_name, exclude_deleted=True)


def test_rename(mega, folder_name):
    file = mega.find(folder_name)
    if file:
        resp = mega.rename(file, folder_name)
        assert isinstance(resp, int)


def test_delete_folder(mega, folder_name):
    folder_node = mega.find(folder_name)[0]
    resp = mega.delete(folder_node)
    assert isinstance(resp, int)


def test_delete(mega, uploaded_file):
    resp = mega.delete(uploaded_file[0])
    assert isinstance(resp, int)


def test_destroy(mega, uploaded_file):
    resp = mega.destroy(uploaded_file[0])
    assert isinstance(resp, int)


def test_download(mega, tmpdir, folder_name):
    # Upload a single file into a folder
    folder = mega.find(folder_name)
    dest_node_id = folder[1]['h']
    mega.upload(__file__, dest=dest_node_id, dest_filename='test.py')
    path = f'{folder_name}/test.py'
    file = mega.find(path)

    output_path = mega.download(file=file,
                                dest_path=tmpdir,
                                dest_filename='test.py')

    assert output_path.read_bytes() == Path(__file__).read_bytes()


def test_download_url(mega, tmpdir):
    output_path = mega.download_url(TEST_PUBLIC_URL, dest_path=tmpdir)

    info = mega.get_public_url_info(TEST_PUBLIC_URL)
    assert output_path.name == info['name']
    assert output_path.stat().st_size == info['size']


def test_empty_trash(folder_name):
    # Always a guest, this would delete the files in the trash of an account
    mega = Mega().login()
    mega.delete(mega.create_folder(folder_name)[folder_name])
    assert mega.get_files_in_node(4)

    assert mega.empty_trash() == 0

    assert mega.get_files_in_node(4) == {}


@pytest.mark.parametrize('url, expected_file_id_and_key', [
    ('https://mega.nz/#!Ue5VRSIQ!kC2E4a4JwfWWCWYNJovGFHlbz8F'
     'N-ISsBAGPzvTjT6k',
     'Ue5VRSIQ!kC2E4a4JwfWWCWYNJovGFHlbz8FN-ISsBAGPzvTjT6k'),
    ('https://mega.nz/file/cH-1D_DR#qH7QOfRcM-7N9riZWdSjsRq'
     '5VDTLfIhThx1capgVA30',
     'cH-1D_DR!qH7QOfRcM-7N9riZWdSjsRq5VDTLfIhThx1capgVA30'),
    ('https://mega.nz/file/cH51DYDR#qH7QOfRcM-7N9riZWdSjsRq'
     '5VDTLfIhThx1capgVA30',
     'cH51DYDR!qH7QOfRcM-7N9riZWdSjsRq5VDTLfIhThx1capgVA30'),
])
def test_parse_url(url, expected_file_id_and_key, mega):
    assert mega._parse_url(url) == expected_file_id_and_key
