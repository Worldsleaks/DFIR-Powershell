"""Advanced offline forensic workflows for independently verified evidence."""
import argparse
import getpass
import json
import sys
from .evidence import Evidence,safe_output
from .report import exclusive
from .timeline import build_timeline

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="command",required=True)
    for name in ("sigma","misp","compare","export","sign","verify-signature","encrypt","decrypt"):
        cmd=sub.add_parser(name);cmd.add_argument("evidence");cmd.add_argument("--verifier",required=True);cmd.add_argument("--sha256")
        if name!="verify-signature":cmd.add_argument("--output",required=True)
        if name=="sigma":cmd.add_argument("--rule",action="append",required=True)
        if name=="misp":cmd.add_argument("--misp-export",required=True)
        if name=="compare":
            cmd.add_argument("--other",required=True);cmd.add_argument("--other-sha256");cmd.add_argument("--confirm-same-host",action="store_true")
        if name in ("sign","verify-signature"):cmd.add_argument("--key",required=True)
        if name=="sign":cmd.add_argument("--prompt-key-password",action="store_true")
        if name=="verify-signature":cmd.add_argument("--signature",required=True)
        if name in ("encrypt","decrypt"):cmd.add_argument("--age",required=True)
        if name=="encrypt":cmd.add_argument("--recipient",required=True)
        if name=="decrypt":cmd.add_argument("--identity",required=True)
    a=p.parse_args(argv)
    try:
        if a.command=="decrypt":
            from .custody import decrypt
            decrypt(a.evidence,a.age,a.identity,a.output,a.verifier,a.sha256);return 0
        if hasattr(a,"output"):safe_output(a.output,a.evidence)
        with Evidence(a.evidence,a.verifier,a.sha256) as evidence:
            if a.command=="sign":
                from .custody import sign
                password=getpass.getpass("PEM key password: ").encode() if a.prompt_key_password else None
                sign(evidence,a.key,a.output,password);return 0
            if a.command=="verify-signature":
                from .custody import verify_signature
                print(json.dumps(verify_signature(evidence,a.key,a.signature)));return 0
            if a.command=="encrypt":
                from .custody import encrypt
                encrypt(evidence,a.age,a.recipient,a.output);return 0
            if a.command=="compare":
                from .compare import compare
                safe_output(a.output,a.other)
                with Evidence(a.other,a.verifier,a.other_sha256) as other:result=compare(evidence,other,a.confirm_same_host)
            else:
                timeline=build_timeline(evidence)
                if a.command=="export":
                    from .export import write_exports
                    write_exports(timeline,a.output,a.evidence);return 2 if timeline["analysis_limited"] or timeline["collection_limited"] else 0
                if a.command=="sigma":
                    from .sigma import evaluate
                    result=evaluate(timeline,a.rule)
                elif a.command=="misp":
                    from .misp import enrich
                    result=enrich(timeline,a.misp_export)
        with exclusive(safe_output(a.output,a.evidence)) as f:json.dump(result,f,ensure_ascii=True,indent=2);f.write("\n")
        return 2 if result.get("unsupported_rules") or result.get("limited") else 0
    except (ValueError,OSError,TimeoutError,ImportError,RecursionError,TypeError) as exc:
        # Do not echo untrusted input or confidential key material.
        print("Advanced operation failed: "+type(exc).__name__,file=sys.stderr);return 1
if __name__=="__main__":raise SystemExit(main())
