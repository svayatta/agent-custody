# A door receipt whose partner verdict is a recorded PingOne Protect evaluation, signed by the PingOne Protect adapter
# and issued by the TypeScript door in pingone_protect.mts. The receipt says the verdict is attested, so the Python
# verifier must confirm it with the adapter's key given as --upstream-key and fail it without, as the TypeScript and
# browser verifiers do (packages/receipts/test/door-pingone-protect.test.ts). Nothing calls Ping.
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from agent_custody import verify as v

CHECK = "fact partner signature (upstream key)"


@pytest.fixture(scope="module")
def protect_receipt(tmp_path_factory):
    node = shutil.which("node")
    assert node, "node is required: the receipt is issued by the TypeScript door"
    d = tmp_path_factory.mktemp("pingone-protect")
    out = subprocess.run([node, str(Path(__file__).with_name("pingone_protect.mts")), str(d)], check=True, capture_output=True, text=True)
    receipt = json.loads(out.stdout)
    assert receipt["status"] == 200, "the door did not relay the arrival Protect judged LOW"
    return receipt


def test_the_python_verifier_accepts_a_pingone_protect_verdict_with_the_adapters_key_only(protect_receipt, capsys):
    r = protect_receipt
    args = [r["bundle"], "--issuer-key", r["doorKey"], "--log", r["log"], "--json"]

    assert v.main(args + ["--upstream-key", r["engineKey"]]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] and next(c for c in report["checks"] if c["name"] == CHECK)["ok"]
    partner = next(f for f in report["fields"] if f["field"] == "fact.partner")
    assert partner["provenance"] == "attested"
    assert json.loads(partner["value"]) == {"engine": "pingone-protect", "verdict": "LOW", "score": 0}

    assert v.main(args) == 1
    assert [c["name"] for c in json.loads(capsys.readouterr().out)["checks"] if not c["ok"]] == [CHECK]
