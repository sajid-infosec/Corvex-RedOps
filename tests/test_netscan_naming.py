"""Guards for what the native network scanner shows users (kept outside tests/netscan/, which the
netscan kit's integrator rewrites): no third-party tool or vendor names in service labels, and the
report label stays neutral."""
import re

from pentestiq.netscan.ports import SERVICE_HINTS
from pentestiq.reporting.model import ENGINE_LABELS

TOOL_NAMES = re.compile(r"metasploit|nessus|openvas|burp|cobalt|nmap|nuclei|shodan|censys|qualys|tenable|rapid7", re.I)


def test_service_hints_name_no_tools():
    assert not {p: n for p, n in SERVICE_HINTS.items() if TOOL_NAMES.search(n)}


def test_engine_label_is_neutral():
    label = ENGINE_LABELS["netscan"]
    assert label.startswith("Corvex-RedOps") and not TOOL_NAMES.search(label)
