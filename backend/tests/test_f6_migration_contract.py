"""Static guards for F6 release candidate; not a substitute for PostgreSQL acceptance."""
from pathlib import Path


def test_f6_source_has_revocation_serialization_and_role_gate():
    source = (Path(__file__).parents[1] / 'migrations/versions/f6c8a0000002_atomic_recovery_activation.py').read_text()
    assert "session_user <> 'memoryshield_activator'" in source
    assert 'LOCK TABLE public.memoryshield_f6_reviewer_key_revocations IN SHARE MODE' in source
    assert 'LOCK TABLE public.recovery_approval_v2_revocations IN SHARE MODE' in source
    assert 'FROM public.memoryshield_f6_trusted_reviewer_keys trusted' in source
    assert 'FROM public.memoryshield_f6_reviewer_key_revocations r' in source
    assert 'SECURITY DEFINER' in source
    assert 'REVOKE ALL ON FUNCTION public.memoryshield_f6_activate' in source
    assert "j.status <> 'verifying'" in source
    assert "v.decision <> 'passed'" in source
    assert 'CREATE TRIGGER trg_f6_key_revocations_immutable' in source
