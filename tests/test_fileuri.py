import pytest
import cross.fileuri as mod

CASES = [
    ("fur_uri_renew", (1,)),
    ("fur_select_order", (1,)),
    ("fur_type_sniff", (1,)),
    ("fur_permission_recheck", (1,)),
    ("fur_dedup_hash", (1,)),
    ("fur_read_fallback", (1,)),
    ("load_fileuri", (1,)),
    ("build_fileuri", (1,)),
    ("render_fileuri", (1,)),
    ("validate_fileuri", (1,)),
    ("metrics_fileuri", (1,)),
    ("audit_fileuri", (1,)),
    ("fallback_fileuri", (1,)),
    ("determinism_fileuri", (1,)),
    ("replay_fileuri", (1,)),
]

@pytest.mark.parametrize("fn_name,args", CASES)
def test_contract(fn_name, args):
    fn = getattr(mod, fn_name)
    assert fn(*args) is not None
