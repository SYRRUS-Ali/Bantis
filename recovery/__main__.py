"""Explicit offline export, verification and clean-directory restore."""
import argparse
import json
from pathlib import Path

from .bundle import export_bundle, read_file, restore_bundle, verify_bundle


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    export = commands.add_parser('export')
    export.add_argument('--plan', type=Path, required=True)
    export.add_argument('--destination', type=Path, required=True)
    export.add_argument('--quiesced', action='store_true')
    for name in ('verify', 'restore'):
        command = commands.add_parser(name)
        command.add_argument('--bundle', type=Path, required=True)
        command.add_argument('--key-file', type=Path)
        command.add_argument('--manifest-sha256', required=name == 'restore')
        if name == 'restore':
            command.add_argument('--destination', type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == 'export':
            result = export_bundle(json.loads(read_file(args.plan, 131072)), args.destination, quiesced=args.quiesced)
        elif args.command == 'verify':
            manifest, checks = verify_bundle(args.bundle, key_file=args.key_file, manifest_sha256=args.manifest_sha256)
            result = {'build': manifest['build'], 'checks': checks, 'deployment_ready': False}
        else:
            result = restore_bundle(args.bundle, args.destination, key_file=args.key_file, manifest_sha256=args.manifest_sha256)
        print(json.dumps(result, indent=2))
        return 0
    except Exception as exc:
        # Asset content, decrypted configuration and keys must never reach error output.
        print(json.dumps({'error': 'Recovery operation failed; inspect private paths, manifest, keys and limits',
                          'error_type': type(exc).__name__, 'deployment_ready': False}))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())