from pathlib import Path
from sigma.collection import SigmaCollection
from sigma.validators.core import validators
from sigma.validation import SigmaValidator

files = sorted(Path("rules").glob("*.yml"))
all_rules = []

for file in files:
    collection = SigmaCollection.from_yaml(file.read_text(encoding="utf-8"))
    all_rules.extend(collection.rules)

active_validators = [
    validator for name, validator in validators.items()
    if "attacktag" not in name.lower()
]

validator = SigmaValidator(active_validators)
validator.finalize()
issues = validator.validate_rules(all_rules)

print("Total YAML files:", len(files))
print("Total rules parsed:", len(all_rules))
print("Validators used:", len(active_validators))
print("Validation issues:", len(issues))

for issue in issues:
    print(issue)
