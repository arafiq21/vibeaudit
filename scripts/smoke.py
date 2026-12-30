"""Exercise the built CLI on synthetic fixtures without external services."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

binary = str(Path(sys.argv[1]).resolve())


def scan(expected, *args):
    result = subprocess.run([binary, "scan", *args], capture_output=True, text=True)
    assert result.returncode == expected, (result.returncode, result.stderr)
    assert secret not in result.stdout + result.stderr
    return result.stdout


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    project = root / "project"
    project.mkdir()
    secret = "sk_live_" + "Z" * 32
    (project / ".env").write_text("KEY=" + secret)
    assert "HIGH" in scan(1, project)
    assert json.loads(scan(1, "--json", project))["score"] == 80
    sarif = json.loads(scan(1, project, "--sarif"))
    assert sarif["runs"][0]["results"][0]["ruleId"] == "SECRET-STRIPE"
    config = root / "review.json"
    config.write_text(json.dumps({"ignore": [
        {"id": "SECRET-STRIPE", "path": ".env", "reason": "Synthetic test"}
    ]}))
    report = json.loads(scan(0, project, "--json", "--config=" + str(config)))
    assert report["coverage"]["suppressed"] == 1
    assert report["findings"] == []
    assert json.loads(scan(2, project, "--history=1", "--json"))["score"] is None
    scan(2, project, "--history=101")
    scan(2, project, "--json", "--sarif")
    scan(2, "https://example.invalid", "--history=1")
print("CLI smoke tests passed")
