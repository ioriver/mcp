"""Generate the schema files in src/schemas/ from the IO River OpenAPI spec.

Usage (re-run whenever the related schemas change in the API):
    pipenv run python scripts/sync_schema.py <path/to/ioriver.yaml>

Requires PyYAML. Each output file holds every definition reachable from its root
schemas, with $refs rewritten to point at "#/definitions/".
"""
import json
import sys
from pathlib import Path

import yaml

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
sys.path.insert(0, str(SRC_DIR))

# pylint: disable=wrong-import-position
from schema_loader import BEHAVIORS_FILE, RESOURCES_FILE, REF_PREFIX, collect_closure

OPENAPI_REF_PREFIX = "#/components/schemas/"

OUTPUTS = {
    BEHAVIORS_FILE: ["Behavior", "DefaultBehavior"],
    RESOURCES_FILE: [
        "Domain", "Origin", "OriginSet", "OriginProbe", "WAFCustomRule", "RateLimitRule",
        "LogDestination", "UserCompute", "ProtocolConfig", "GeoRestriction",
    ],
}


def rewrite_refs(node):
    """Rewrite $ref values and discriminator mapping targets, which both hold schema paths."""
    if isinstance(node, dict):
        return {key: rewrite_refs(value) for key, value in node.items()}
    if isinstance(node, list):
        return [rewrite_refs(item) for item in node]
    if isinstance(node, str) and node.startswith(OPENAPI_REF_PREFIX):
        return REF_PREFIX + node.removeprefix(OPENAPI_REF_PREFIX)
    return node


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    with open(sys.argv[1], encoding="utf-8") as f:
        schemas = yaml.safe_load(f)["components"]["schemas"]

    for output_file, roots in OUTPUTS.items():
        names = sorted(collect_closure(schemas, roots, OPENAPI_REF_PREFIX))
        output = {"definitions": {name: rewrite_refs(schemas[name]) for name in names}}
        output_file.parent.mkdir(parents=True, exist_ok=True)
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(output, f, indent=2, sort_keys=True)
            f.write("\n")
        print(f"Wrote {len(names)} definitions to {output_file}")


if __name__ == "__main__":
    main()
