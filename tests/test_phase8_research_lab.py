import pytest
from backend.app.core.research_lab import parse_memory_kib, capture_local_manifest, PACKAGE_NAMES

VALID='MemTotal: 2048 kB\nMemAvailable: 1024 kB\nSwapTotal: 512 kB\nSwapFree: 256 kB\n'


def test_memory_inventory():
    assert parse_memory_kib(VALID+'PrivateField: ignored\n')=={'MemTotal':2048,'MemAvailable':1024,'SwapTotal':512,'SwapFree':256}


@pytest.mark.parametrize('text', [None, '', VALID+'MemTotal: 2048 kB\n', VALID.replace('1024','4096'), VALID.replace('256','1024'), VALID.replace('2048 kB','0 kB'), VALID.replace('1024 kB','-1 kB'), VALID.replace('1024 kB','1 MB'), VALID.replace('1024 kB','1.0 kB'), VALID.replace('1024 kB','１ kB'), VALID.replace('SwapFree: 256 kB\n',''), 'x'*65537])
def test_invalid_memory_inventory(text):
    with pytest.raises(ValueError):
        parse_memory_kib(text)


def test_manifest_allowlisted():
    result=capture_local_manifest()
    assert set(result)=={'schema_version','python','python_implementation','kernel_release','architecture','sqlite','logical_cpu_count','cpu_affinity_count','memory_kib','packages','clock_monotonic','clock_adjustable','clock_resolution_seconds','benchmark_executed','network_isolation_verified','operational_execution_authorized'}
    assert set(result['packages'])==set(PACKAGE_NAMES)
    assert result['clock_monotonic'] and not result['clock_adjustable']
    assert result['clock_resolution_seconds']>0
    assert result['memory_kib']['MemTotal']>0
    assert not result['benchmark_executed'] and not result['network_isolation_verified'] and not result['operational_execution_authorized']
