import pytest

import plugin_hooks_check as P


@pytest.mark.parametrize("check", P.CHECKS, ids=lambda c: c.__name__[6:])
def test_plugin(check, tmp_path):
    check(tmp_path)
