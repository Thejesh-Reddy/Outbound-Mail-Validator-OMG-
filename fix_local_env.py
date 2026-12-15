from pathlib import Path
import re
import shutil
root = Path(__file__).resolve().parent
path = root / "n-omg.env"
if not path.is_file():
    raise SystemExit("Run from the project root containing n-omg.env")
updates = {
    "OMG_URL_THREAT_DIR": (root / "URL" / "data").as_posix(),
    "OMG_MODEL_PATH": str(root / "Content/models/email_classifier_v7_candidate.joblib").replace("\\", "/"),
    "OMG_RULES_PATH": str(root / "Content/data/omg_rules.json").replace("\\", "/"),
    "OMG_URL_THREAT_MAX_AGE_SECONDS": "172800",
}
for key in ("OMG_URL_THREAT_DIR", "OMG_MODEL_PATH", "OMG_RULES_PATH"):
    if not Path(updates[key]).exists():
        raise SystemExit(f"Missing {key}: {updates[key]}")
text = path.read_text(encoding="utf-8-sig")
backup = path.with_name("n-omg.env.before-url-fix")
if not backup.exists():
    shutil.copy2(path, backup)
lines = [line for line in text.splitlines() if not any(re.match(r"^\s*(?:export\s+)?"+key+r"\s*=", line) for key in updates)]
lines += [f'{key}="{value}"' for key,value in updates.items()]
path.write_text("\n".join(lines)+"\n", encoding="utf-8")
print("Local configuration updated; credentials preserved. Restart API.")
