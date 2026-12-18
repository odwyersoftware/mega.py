import pytest

from mega.errors import RequestError, _CODE_TO_DESCRIPTIONS


@pytest.mark.parametrize('code, exp_message',
                         [(code, f'{desc[0]}, {desc[1]}')
                          for code, desc in _CODE_TO_DESCRIPTIONS.items()])
def test_request_error(code, exp_message):
    exc = RequestError(code)

    assert exc.code == code
    assert exc.message == exp_message
    assert str(exc) == exp_message


def test_request_error_with_text_message():
    assert str(RequestError('Url key missing')) == 'Url key missing'


def test_request_error_with_unknown_code():
    exc = RequestError(-999)

    assert exc.code == -999
    assert str(exc) == 'EUNKNOWN, Unknown error code -999'
