import os
import uuid
from mega import Mega


def test():
    """
    Enter your account details to begin
    comment/uncomment lines to test various parts of the API
    see readme.md for more information
    """
    unique = str(uuid.uuid4())
    # user details
    # leave these out to use a temporary guest account
    email = os.environ.get('EMAIL')
    password = os.environ.get('PASS')

    mega = Mega()
    # mega = Mega({'verbose': True})  # verbose option for print output

    # login
    m = mega.login(email, password)

    # get user details
    details = m.get_user()
    print(details)

    # get account files
    files = m.get_files()

    # get account disk quota in MB
    print((m.get_quota()))
    # get account storage space
    print((m.get_storage_space()))

    # example iterate over files
    for file in files:
        print((files[file]))

    # upload file
    print((m.upload(filename='examples.py',
                    dest_filename=f'examples_{unique}.py')))

    # search for a file in account
    file = m.find(f'examples_{unique}.py')

    if file:
        # get public link, guest accounts can not do this
        if email:
            print(m.get_link(file))

        # download file. by file object or url
        print(m.download(file, '/tmp'))
        # m.download_url('https://mega.nz/file/...')

        # delete or destroy file. by id or url
        print((m.delete(file[0])))
        # print(m.destroy(file[0]))
        # print(m.delete_url('https://mega.nz/file/...'))
        # print(m.destroy_url('https://mega.nz/file/...'))

    # empty trash, deletes everything in it for good
    # print((m.empty_trash()))


if __name__ == '__main__':
    test()
